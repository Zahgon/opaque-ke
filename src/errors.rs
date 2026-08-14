
use core::convert::Infallible;
use core::error::Error;
use core::fmt::Debug;

use displaydoc::Display;

#[derive(Clone, Copy, Display, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum InternalError {
    
    HashToScalar,
    
    HkdfError,
    
    HmacError,
    
    KsfError,
    
    KemError,
    
    SealOpenHmacError,
    
    IncompatibleEnvelopeModeError,
    
    OprfError(voprf::Error),
    
    OprfInternalError(voprf::InternalError),
}

impl Debug for InternalError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { panic!("STUB: not implemented") }
}

impl Error for InternalError {}

impl From<voprf::Error> for InternalError {
    fn from(voprf_error: voprf::Error) -> Self { panic!("STUB: not implemented") }
}

impl From<voprf::Error> for ProtocolError {
    fn from(voprf_error: voprf::Error) -> Self { panic!("STUB: not implemented") }
}

impl From<voprf::InternalError> for ProtocolError {
    fn from(voprf_error: voprf::InternalError) -> Self { panic!("STUB: not implemented") }
}

#[derive(Clone, Copy, Display, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ProtocolError<T = Infallible> {
    
    LibraryError(InternalError),
    
    InvalidLoginError,
    
    SerializationError,
    
    #[allow(clippy::doc_markdown, unused_assignments)]
    SizeError {
        
        name: &'static str,
        
        len: usize,
        
        actual_len: usize,
    },
    
    ReflectedValueError,
    
    Custom(T),
}

impl<T: Debug> Debug for ProtocolError<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { panic!("STUB: not implemented") }
}

impl<T: Error> Error for ProtocolError<T> {}

impl<T> From<InternalError> for ProtocolError<T> {
    fn from(e: InternalError) -> ProtocolError<T> { panic!("STUB: not implemented") }
}

impl<T> From<::core::convert::Infallible> for ProtocolError<T> {
    fn from(_: ::core::convert::Infallible) -> Self { panic!("STUB: not implemented") }
}

impl ProtocolError {
    
    pub fn into_custom<T>(self) -> ProtocolError<T> { panic!("STUB: not implemented") }
}
