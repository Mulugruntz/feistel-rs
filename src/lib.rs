pub mod core;

use num_bigint::BigUint;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

type Event = (usize, String, usize, f64, f64, String, bool);
type EncodeResult = (Option<Vec<u32>>, Option<String>, Vec<Event>);

#[pyclass]
struct NativeCipher {
    cipher: core::Cipher,
}

#[pymethods]
impl NativeCipher {
    #[new]
    fn new() -> Self {
        Self {
            cipher: core::Cipher::default(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add_config(
        &mut self,
        chunk_bits: Vec<usize>,
        alphabet: Vec<u32>,
        output_length: usize,
        secret_key: Vec<u8>,
        rounds: u8,
        description: String,
        chunk_warn_ratio: f64,
        chunk_error_ratio: f64,
    ) -> PyResult<()> {
        self.cipher
            .add_config(core::Config {
                chunk_bits,
                alphabet,
                output_length,
                secret_key,
                rounds,
                description,
                chunk_warn_ratio,
                chunk_error_ratio,
            })
            .map_err(|error| PyValueError::new_err(error.to_string()))
    }

    fn encode(&self, chunks: Vec<String>, encoding_length: usize) -> PyResult<EncodeResult> {
        let chunks: Vec<BigUint> = chunks
            .iter()
            .map(|value| BigUint::parse_bytes(value.as_bytes(), 16).ok_or(()))
            .collect::<Result<_, _>>()
            .map_err(|_| PyValueError::new_err("invalid chunk"))?;
        let mut events = Vec::new();
        let result = self.cipher.encode(&chunks, encoding_length, |event| {
            events.push((
                event.index,
                event.value.to_str_radix(16),
                event.width,
                event.utilization,
                event.threshold,
                event.description,
                event.severity == core::Severity::Error,
            ));
        });
        Ok(match result {
            Ok(output) => (Some(output), None, events),
            Err(error) => (None, Some(error.to_string()), events),
        })
    }

    fn decode(&self, encoded: Vec<u32>, num_chunks: usize) -> PyResult<Vec<String>> {
        self.cipher
            .decode(&encoded, num_chunks)
            .map(|chunks| chunks.iter().map(|chunk| chunk.to_str_radix(16)).collect())
            .map_err(|error| PyValueError::new_err(error.to_string()))
    }
}

#[pymodule]
fn _core(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<NativeCipher>()?;
    Ok(())
}
