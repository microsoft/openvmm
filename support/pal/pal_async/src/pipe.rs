// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Asynchronous OS pipes.

pub use crate::sys::pipe::PolledPipe;

#[cfg(test)]
mod tests {
    use super::PolledPipe;
    use crate::DefaultDriver;
    use futures::AsyncReadExt;
    use futures::AsyncWriteExt;
    use pal_async_test::async_test;

    #[async_test]
    async fn pipe(driver: DefaultDriver) {
        let (mut a, mut b) = PolledPipe::pair(&driver).unwrap();
        b.write_all(b"abc").await.unwrap();
        let mut v = vec![0; 3];
        a.read_exact(&mut v).await.unwrap();
        assert_eq!(v.as_slice(), b"abc");
        let mut read = a.read_to_end(&mut v);
        assert!(futures::poll!(&mut read).is_pending());
        b.write_all(b"def").await.unwrap();
        drop(b);
        read.await.unwrap();
        assert_eq!(v.as_slice(), b"abcdef");
    }
}
