// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Behavioral tests for the VMGS broker, client, store, and resolver.

use super::*;
use disk_hook::HookDisk;
use non_volatile_store::VmgsNonVolatileStore;
use pal_async::DefaultDriver;
use pal_async::async_test;
use resolver::VmgsFileResolver;
use resolver::VmgsFileResolverError;
use test_with_tracing::test;
use vm_resource::AsyncResolveResource;
use vm_resource::ResourceResolver;
use vmcore::non_volatile_store::NonVolatileStore;
use vmgs_format::FileId;
use vmgs_resources::VmgsFileHandle;

const TEST_DISK_SIZE: u64 = 4 * 1024 * 1024;
const TEST_SECTOR_SIZE: u32 = 512;
const INITIAL_NVRAM_BYTES: [u8; 4] = [0x00, 0xff, 0x07, 0x00];
const REPLACEMENT_NVRAM_BYTES: &[u8] = b"replacement";
const DISCONNECTED_WRITE_BYTE: u8 = 0x01;
const DISCONNECTED_PERSIST_BYTE: u8 = 0x02;

#[cfg(feature = "encryption")]
const TEST_ENCRYPTION_KEY: [u8; 32] = [0x43; 32];
#[cfg(feature = "encryption")]
const ENCRYPTED_NVRAM_BYTES: &[u8] = b"encrypted nvram";
#[cfg(feature = "encryption")]
const DOWNGRADE_PLAINTEXT_BYTES: &[u8] = b"downgrade";

async fn spawn_formatted_broker(
    driver: DefaultDriver,
    disk_size: u64,
    sector_size: u32,
) -> (VmgsClient, Task<()>) {
    let disk = HookDisk::new(disk_size, sector_size).into_disk();
    let vmgs = vmgs::Vmgs::format_new(disk, None).await.unwrap();
    spawn_vmgs_broker(driver, vmgs)
}

#[cfg(feature = "encryption")]
async fn spawn_encrypted_broker(
    driver: DefaultDriver,
    disk_size: u64,
    sector_size: u32,
    key: &[u8],
) -> (VmgsClient, Task<()>) {
    let disk = HookDisk::new(disk_size, sector_size).into_disk();
    let mut vmgs = vmgs::Vmgs::format_new(disk, None).await.unwrap();
    vmgs.update_encryption_key(key, vmgs_format::EncryptionAlgorithm::AES_GCM)
        .await
        .unwrap();
    spawn_vmgs_broker(driver, vmgs)
}

async fn resolve_vmgs_store(
    client: &VmgsClient,
    file_id: FileId,
    encrypted: bool,
) -> Result<Box<dyn NonVolatileStore>, VmgsFileResolverError> {
    let mut resolver = ResourceResolver::new();
    resolver.add_resolver(client.clone());
    VmgsFileResolver
        .resolve(
            &resolver,
            VmgsFileHandle {
                file_id: file_id.0,
                encrypted,
            },
            &(),
        )
        .await
        .map(|resolved| resolved.0)
}

fn assert_broker_offline<T>(result: Result<T, VmgsClientError>) {
    assert!(matches!(result, Err(VmgsClientError::BrokerOffline(_))));
}

// Test: Persist and inspect an NVRAM file through a resolved store and clone.
// Expected: Unallocated files restore as None, writes persist exact bytes, and
//           file info reports matching valid size and unencrypted metadata.
#[async_test]
async fn shared_store_persistence_and_file_info(driver: DefaultDriver) {
    let (client, task) = spawn_formatted_broker(driver, TEST_DISK_SIZE, TEST_SECTOR_SIZE).await;
    let observer = client.clone();
    let mut store = resolve_vmgs_store(&client, FileId::BIOS_NVRAM, false)
        .await
        .unwrap();
    assert_eq!(store.restore().await.unwrap(), None);
    store.persist(INITIAL_NVRAM_BYTES.to_vec()).await.unwrap();
    assert_eq!(
        observer.read_file(FileId::BIOS_NVRAM).await.unwrap(),
        INITIAL_NVRAM_BYTES
    );
    let info = observer.get_file_info(FileId::BIOS_NVRAM).await.unwrap();
    assert_eq!(info.valid_bytes, INITIAL_NVRAM_BYTES.len() as u64);
    assert!(info.allocated_bytes >= info.valid_bytes);
    assert!(!info.encrypted);
    drop((observer, store, client));
    task.await;
}

// Test: Write an empty file and delete it across cloned broker clients.
// Expected: Empty writes read back empty rather than missing, and deletion
//           returns FileInfoNotAllocated to cloned clients.
#[async_test]
async fn shared_client_empty_file_and_delete(driver: DefaultDriver) {
    let (client, task) = spawn_formatted_broker(driver, TEST_DISK_SIZE, TEST_SECTOR_SIZE).await;
    let observer = client.clone();
    client
        .write_file(FileId::TPM_PPI, Vec::new())
        .await
        .unwrap();
    assert!(
        observer
            .read_file(FileId::TPM_PPI)
            .await
            .unwrap()
            .is_empty()
    );
    client.delete_file(FileId::TPM_PPI).await.unwrap();
    assert!(matches!(
        observer.read_file(FileId::TPM_PPI).await,
        Err(VmgsClientError::Vmgs(VmgsBrokerError::FileInfoNotAllocated))
    ));
    drop((observer, client));
    task.await;
}

// Test: Replace persisted NVRAM data and save VMGS state via VmgsThinClient.
// Expected: Reopening from the saved metadata reads back the replacement bytes.
#[async_test]
async fn resolved_store_replacement_and_saved_metadata(driver: DefaultDriver) {
    let disk = HookDisk::new(TEST_DISK_SIZE, TEST_SECTOR_SIZE).into_disk();
    let vmgs = vmgs::Vmgs::format_new(disk.clone(), None).await.unwrap();
    let (client, task) = spawn_vmgs_broker(driver, vmgs);
    let observer = client.clone();
    let mut store = resolve_vmgs_store(&client, FileId::BIOS_NVRAM, false)
        .await
        .unwrap();
    store.persist(INITIAL_NVRAM_BYTES.to_vec()).await.unwrap();
    store
        .persist(REPLACEMENT_NVRAM_BYTES.to_vec())
        .await
        .unwrap();
    let thin = VmgsThinClient::new(observer);
    let saved = thin.save().await.unwrap();
    drop((thin, store, client));
    task.await;
    let mut reopened = vmgs::Vmgs::open_from_saved(disk, saved, None);
    assert_eq!(
        reopened.read_file(FileId::BIOS_NVRAM).await.unwrap(),
        REPLACEMENT_NVRAM_BYTES
    );
}

// Test: Resolve a VMGS-backed store without its platform client.
// Expected: Resolution fails with the typed client error rather than producing
//           a store that silently discards persistent data.
#[async_test]
async fn store_resolution_requires_platform_client() {
    let error = VmgsFileResolver
        .resolve(
            &ResourceResolver::new(),
            VmgsFileHandle {
                file_id: FileId::BIOS_NVRAM.0,
                encrypted: false,
            },
            &(),
        )
        .await;
    assert!(matches!(error, Err(VmgsFileResolverError::Client(_))));
}

// Test: Shut down the broker while clients and a store remain alive.
// Expected: Read, write, delete, save, and NVRAM operations report errors, not
//           successful writes or the missing-file initialization result.
#[async_test]
async fn disconnected_store_is_not_an_empty_store(driver: DefaultDriver) {
    let (client, task) = spawn_formatted_broker(driver, TEST_DISK_SIZE, TEST_SECTOR_SIZE).await;
    let mut store = VmgsNonVolatileStore::new(client.clone(), FileId::BIOS_NVRAM, false).unwrap();
    task.cancel().await;
    assert_broker_offline(client.read_file(FileId::BIOS_NVRAM).await);
    assert_broker_offline(client.get_file_info(FileId::BIOS_NVRAM).await);
    assert_broker_offline(
        client
            .write_file(FileId::BIOS_NVRAM, vec![DISCONNECTED_WRITE_BYTE])
            .await,
    );
    assert_broker_offline(client.delete_file(FileId::BIOS_NVRAM).await);
    assert_broker_offline(client.save().await);
    assert!(store.restore().await.is_err());
    assert!(
        store
            .persist(vec![DISCONNECTED_PERSIST_BYTE])
            .await
            .is_err()
    );
}

// Test: Request encrypted persistence from an encryption-enabled broker.
// Expected: NVRAM roundtrips as encrypted bytes and plaintext overwrites cannot
//           silently downgrade the existing file.
#[cfg(feature = "encryption")]
#[async_test]
async fn encrypted_store_prevents_plaintext_downgrade(driver: DefaultDriver) {
    let (client, task) = spawn_encrypted_broker(
        driver,
        TEST_DISK_SIZE,
        TEST_SECTOR_SIZE,
        &TEST_ENCRYPTION_KEY,
    )
    .await;
    let mut store = VmgsNonVolatileStore::new(client.clone(), FileId::BIOS_NVRAM, true).unwrap();
    store.persist(ENCRYPTED_NVRAM_BYTES.to_vec()).await.unwrap();
    let info = client.get_file_info(FileId::BIOS_NVRAM).await.unwrap();
    assert!(info.encrypted);
    let downgrade = client
        .write_file(FileId::BIOS_NVRAM, DOWNGRADE_PLAINTEXT_BYTES.to_vec())
        .await;
    assert!(matches!(downgrade, Err(VmgsClientError::Vmgs(_))));
    let restored = store.restore().await.unwrap().unwrap();
    assert_eq!(restored, ENCRYPTED_NVRAM_BYTES);
    drop((store, client));
    task.await;
}

// Test: Request encrypted storage from a build without encryption support.
// Expected: Both direct construction and resource resolution reject it before
//           a caller can accidentally persist plaintext.
#[cfg(not(feature = "encryption"))]
#[async_test]
async fn unavailable_encryption_is_rejected(driver: DefaultDriver) {
    let (client, task) = spawn_formatted_broker(driver, TEST_DISK_SIZE, TEST_SECTOR_SIZE).await;
    assert!(VmgsNonVolatileStore::new(client.clone(), FileId::BIOS_NVRAM, true).is_err());
    let result = resolve_vmgs_store(&client, FileId::BIOS_NVRAM, true).await;
    assert!(matches!(result, Err(VmgsFileResolverError::Store(_))));
    drop(client);
    task.await;
}
