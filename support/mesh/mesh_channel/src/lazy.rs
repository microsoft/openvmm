// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Methods for lazily looking up serialize and deserialize functions for a
//! type.
//!
//! This mechanism is used to allow a type's serialize and deserialize functions
//! to only be instantiated by the compiler if it is actually possible to call
//! them at runtime. If it's known to be impossible for a given type to be
//! serialized/deserialized, then there is no reason to include the generated
//! code in the binary. This has two advanges:
//!
//! * Reduces code side by not including code for types that will never be sent
//!   across a process boundary.
//! * Makes it possible to support mesh channels over types that cannot be
//!   serialized at all.
//!
//! Ordinarily the linker would be able to eliminate dead code, but because of
//! the way mesh ports work, the linker cannot statically determine that these
//! serialize functions are dead.
//!
//! So instead, at the point where it becomes possible for a mesh port to need
//! to serialize or deserialize its contents (i.e. when serializing the port, or
//! when changing the port's type so that the port's peer might need to
//! serialize+deserialize to convert the message types), we set the associated
//! serialize/deserialize functions.
//!
//! For now, we store those function pointers in a global map, which we try to
//! avoid accessing more than necessary to avoid expensive RwLock operations.
//! This would become simpler if Rust supported generic/associated statics, so
//! that the serialize/deserialize functions could just be some static data
//! associated with each type T. Alas.
//!
//! Another alternative might be to use weak linkage somehow, but this is not
//! exposed in stable Rust.

use mesh_node::message::MeshPayload;
use mesh_node::message::SerializeMessage;
use mesh_node::resource::Resource;
use mesh_node::resource::SerializedMessage;
use mesh_protobuf::MessageEncode;
use mesh_protobuf::encoding::SerializedMessageEncoder;
use mesh_protobuf::protobuf::MessageSizer;
use mesh_protobuf::protobuf::MessageWriter;
use parking_lot::MappedRwLockReadGuard;
use parking_lot::RwLock;
use parking_lot::RwLockReadGuard;
use std::any::Any;
use std::any::TypeId;
use std::collections::HashMap;
use std::marker::PhantomData;

/// A serializer type for `T`, to be used with [`LazyMessage`].
#[repr(transparent)]
pub struct SerializeFn<T>(static_ref::StaticRef<dyn DynMessageEncode<T>>);

trait DynMessageEncode<T>: Send + Sync {
    fn compute_message_size(&self, msg: &mut T, sizer: MessageSizer<'_>);
    fn write_message(&self, msg: T, writer: MessageWriter<'_, '_, Resource>);
}

struct DynEncoder<E>(PhantomData<E>);

impl<T, E> DynMessageEncode<T> for DynEncoder<E>
where
    E: MessageEncode<T, Resource> + Send + Sync,
{
    fn compute_message_size(&self, msg: &mut T, sizer: MessageSizer<'_>) {
        E::compute_message_size(msg, sizer)
    }

    fn write_message(&self, msg: T, writer: MessageWriter<'_, '_, Resource>) {
        E::write_message(msg, writer)
    }
}

impl<T> Copy for SerializeFn<T> {}

impl<T> Clone for SerializeFn<T> {
    fn clone(&self) -> Self {
        *self
    }
}

/// A deserializer type for `T`, to be used with [`LazyMessage`].
#[repr(transparent)]
pub struct DeserializeFn<T>(fn(SerializedMessage) -> Result<T, mesh_protobuf::Error>);

impl<T> Copy for DeserializeFn<T> {}

impl<T> Clone for DeserializeFn<T> {
    fn clone(&self) -> Self {
        *self
    }
}

/// Map from `TypeId::of::<T>()` to a `(SerializeFn<T>, DeserializeFn<T>)`.
static SERIALIZE: RwLock<Option<HashMap<TypeId, Box<dyn Any + Send + Sync>>>> = RwLock::new(None);

static SERIALIZED_MESSAGE_SERIALIZE: SerializeFn<SerializedMessage> =
    SerializeFn(static_ref::StaticRef::new(&DynEncoder::<
        SerializedMessageEncoder,
    >(PhantomData)));

static SERIALIZED_MESSAGE_DESERIALIZE: DeserializeFn<SerializedMessage> =
    DeserializeFn(Result::<SerializedMessage, mesh_protobuf::Error>::Ok);

/// Returns the serializer and deserializer for `SerializedMessage` if `T` is
/// `SerializedMessage`.
fn serialized_message_entries<T: 'static>() -> Option<(SerializeFn<T>, DeserializeFn<T>)> {
    let serialize = (&SERIALIZED_MESSAGE_SERIALIZE as &dyn Any).downcast_ref::<SerializeFn<T>>()?;
    let deserialize =
        (&SERIALIZED_MESSAGE_DESERIALIZE as &dyn Any).downcast_ref::<DeserializeFn<T>>()?;
    Some((*serialize, *deserialize))
}

pub fn ensure_serializable<T: 'static + MeshPayload>() -> (SerializeFn<T>, DeserializeFn<T>) {
    if let Some(entries) = serialized_message_entries::<T>() {
        entries
    } else if let Some(entries) = entries::<T>() {
        entries
    } else {
        let serialize = SerializeFn(static_ref::StaticRef::new(&DynEncoder::<
            <T as MeshPayload>::Encoding,
        >(PhantomData)));
        let deserialize = DeserializeFn(SerializedMessage::into_message);
        set_entries(TypeId::of::<T>(), Box::new((serialize, deserialize)));
        (serialize, deserialize)
    }
}

// Keep locking and map operations non-generic to avoid per-message-type codegen.
fn set_entries(id: TypeId, entries: Box<dyn Any + Send + Sync>) {
    SERIALIZE
        .write()
        .get_or_insert_default()
        .insert(id, entries);
}

fn entry(id: TypeId) -> Option<MappedRwLockReadGuard<'static, dyn Any + Send + Sync>> {
    RwLockReadGuard::try_map(SERIALIZE.read(), |entries| {
        Some(entries.as_ref()?.get(&id)?.as_ref())
    })
    .ok()
}

fn entries<T: 'static>() -> Option<(SerializeFn<T>, DeserializeFn<T>)> {
    entry(TypeId::of::<T>())?
        .downcast_ref::<(SerializeFn<T>, DeserializeFn<T>)>()
        .copied()
}

/// Gets the serializer for `T`, if [`ensure_serializable::<T>`] has been
/// called.
pub fn serializer<T: 'static>() -> Option<SerializeFn<T>> {
    let (serialize, _) = serialized_message_entries::<T>().or_else(entries::<T>)?;
    Some(serialize)
}

/// Gets the deserializer for `T`, if [`ensure_serializable::<T>`] has been
/// called.
pub fn deserializer<T: 'static>() -> Option<DeserializeFn<T>> {
    let (_, deserialize) = serialized_message_entries::<T>().or_else(entries::<T>)?;
    Some(deserialize)
}

// A message that might be able to be serialized.
pub struct LazyMessage<T> {
    msg: T,
    serialize: Option<SerializeFn<T>>,
}

impl<T: 'static + Send> LazyMessage<T> {
    // Creates a new message wrapping `data`, which will be lazily serialized
    // when needed.
    //
    // If a serialize function is not provided, then one will be looked up at
    // serialize time. In this case, the caller is responsible for ensuring that
    // [`crate::lazy::ensure_serializable`] has been called before calling
    // [`Self::serialize`] on this result.
    pub fn new(data: T, serialize: Option<SerializeFn<T>>) -> Self {
        LazyMessage {
            msg: data,
            serialize,
        }
    }
}

impl<T: 'static + Send> SerializeMessage for LazyMessage<T> {
    type Concrete = T;

    fn compute_message_size(&mut self, sizer: MessageSizer<'_>) {
        let serialize = self
            .serialize
            .get_or_insert_with(|| serializer::<T>().expect("missing serialize for T"));

        serialize.0.compute_message_size(&mut self.msg, sizer);
    }

    fn write_message(self, writer: MessageWriter<'_, '_, Resource>) {
        self.serialize.unwrap().0.write_message(self.msg, writer);
    }

    fn extract(self) -> Self::Concrete {
        self.msg
    }
}

/// Parses the method, using the provided deserialize function to
/// deserialize it if necessary.
///
/// If no deserialize function is provided, then one will be looked up when
/// necessary. The caller is responsible for ensuring
/// [`crate::lazy::ensure_serializable`] has been called if the message
/// might be in serialized state.
pub fn lazy_parse<T: 'static + Send>(
    serialized: SerializedMessage,
    cache: &mut Option<DeserializeFn<T>>,
) -> Result<T, mesh_protobuf::Error> {
    let deserialize =
        *cache.get_or_insert_with(|| deserializer::<T>().expect("missing deserialize"));
    (deserialize.0)(serialized)
}

mod static_ref {
    // UNSAFETY: Implementing a `'static` reference without a `T: 'static` bound.
    #![expect(unsafe_code)]

    use std::ops::Deref;

    /// This is equivalent to a `&'static T`, except that it does not require a
    /// lifetime bound on `T` just to declare it.
    #[repr(transparent)]
    pub struct StaticRef<T: ?Sized>(*const T);

    impl<T: ?Sized> StaticRef<T> {
        pub const fn new(x: &'static T) -> Self {
            Self(x)
        }
    }

    impl<T: ?Sized> From<&'static T> for StaticRef<T> {
        fn from(x: &'static T) -> Self {
            Self(x)
        }
    }

    impl<T: ?Sized> Deref for StaticRef<T> {
        type Target = T;

        fn deref(&self) -> &T {
            // SAFETY: the inner T is known to be a valid object with 'static
            // lifetime.
            unsafe { &*self.0 }
        }
    }

    impl<T: ?Sized> Copy for StaticRef<T> {}

    impl<T: ?Sized> Clone for StaticRef<T> {
        fn clone(&self) -> Self {
            *self
        }
    }

    /// SAFETY: &'static T is Send if T is Sync.
    unsafe impl<T: ?Sized + Sync> Send for StaticRef<T> {}

    /// SAFETY: &'static T is Sync if T is Sync.
    unsafe impl<T: ?Sized + Sync> Sync for StaticRef<T> {}
}

#[cfg(test)]
mod tests {
    use super::LazyMessage;
    use super::deserializer;
    use super::ensure_serializable;
    use super::lazy_parse;
    use super::serializer;
    use mesh_node::message::OwnedMessage;
    use mesh_node::resource::SerializedMessage;
    use test_with_tracing::test;

    #[derive(mesh_protobuf::Protobuf, Debug, Clone, PartialEq, Eq)]
    struct LazyTestMessage {
        a: u32,
        b: String,
    }

    #[test]
    fn registered_functions_round_trip() {
        // Use a type private to this test so that the global registry is in a
        // known state.
        assert!(serializer::<LazyTestMessage>().is_none());
        assert!(deserializer::<LazyTestMessage>().is_none());
        let (_, deserialize) = ensure_serializable::<LazyTestMessage>();
        // A second call finds the existing registration.
        let (serialize, _) = ensure_serializable::<LazyTestMessage>();

        let msg = LazyTestMessage {
            a: 5,
            b: "hello".into(),
        };

        // Serialize via an explicit serializer and via a registry lookup.
        let explicit =
            OwnedMessage::new(LazyMessage::new(msg.clone(), Some(serialize))).serialize();
        let looked_up = OwnedMessage::new(LazyMessage::new(msg.clone(), None)).serialize();
        assert_eq!(explicit.data, looked_up.data);

        assert_eq!((deserialize.0)(explicit).unwrap(), msg);
        let mut cache = None::<super::DeserializeFn<LazyTestMessage>>;
        assert_eq!(lazy_parse(looked_up, &mut cache).unwrap(), msg);
        assert!(cache.is_some());
    }

    #[test]
    fn serialized_message_is_identity() {
        let (_, deserialize) = ensure_serializable::<SerializedMessage>();
        assert!(serializer::<SerializedMessage>().is_some());
        let serialized = SerializedMessage::from_message((1u32, String::from("x")));
        let data = serialized.data.clone();
        let parsed = (deserialize.0)(serialized).unwrap();
        assert_eq!(parsed.data, data);
        let parsed = (deserializer::<SerializedMessage>().unwrap().0)(parsed).unwrap();
        assert_eq!(parsed.data, data);

        // Serializing an unserialized `SerializedMessage` writes its contents.
        let reserialized = OwnedMessage::new(LazyMessage::new(parsed, None)).serialize();
        assert_eq!(reserialized.data, data);
    }
}
