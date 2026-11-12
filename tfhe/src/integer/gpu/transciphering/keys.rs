use crate::core_crypto::gpu::CudaStreams;
use crate::integer::gpu::CudaOprfServerKey;
use crate::transciphering::ExpandedTranscipheringServerKey;

/// GPU counterpart of [TranscipheringServerKey](crate::transciphering::TranscipheringServerKey).
///
/// Taking this rather than a plain [CudaOprfServerKey] is what keeps the ciphers from drawing
/// their key material from the general purpose OPRF key or, through it, from the compute key.
pub struct CudaTranscipheringServerKey {
    oprf_key: CudaOprfServerKey,
}

impl CudaTranscipheringServerKey {
    pub fn from_expanded_cpu(
        expanded: &ExpandedTranscipheringServerKey,
        streams: &CudaStreams,
    ) -> Self {
        Self {
            oprf_key: CudaOprfServerKey::from_expanded_shortint_cpu(expanded.oprf_key(), streams),
        }
    }

    pub fn oprf_key(&self) -> &CudaOprfServerKey {
        &self.oprf_key
    }
}
