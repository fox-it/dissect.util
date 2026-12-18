use brotli::enc::{BrotliEncoderParams, StandardAlloc};
use brotli::{BrotliCompress, BrotliDecompressStream, BrotliResult, BrotliState};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::buffer::Buffer;

const OUTPUT_BUFFER_SIZE: usize = 64 * 1024;

/// Brotli compress bytes.
///
/// The arguments have the same names and defaults as those of the ``brotli`` package on PyPI.
///
/// Unlike the Python implementation, this function does not support streaming compression
/// (i.e. reading from a file-like object).
///
/// Args:
///     src: Bytes to compress.
///     quality: The compression level, from 0 (fastest) to 11 (smallest output).
///     lgwin: The base 2 logarithm of the window size, from 10 to 24.
///
/// Returns:
///     The compressed data.
///
#[pyfunction]
#[pyo3(signature = (src, quality=11, lgwin=22))]
fn compress(py: Python<'_>, src: Buffer, quality: i32, lgwin: i32) -> PyResult<Bound<'_, PyBytes>> {
    // The encoder changes values that are out of range to the nearest valid value
    if !(0..=11).contains(&quality) {
        return Err(PyValueError::new_err("Invalid Brotli quality"));
    }

    if !(10..=24).contains(&lgwin) {
        return Err(PyValueError::new_err("Invalid Brotli window size"));
    }

    let params = BrotliEncoderParams {
        quality,
        lgwin,
        size_hint: src.len(),
        ..Default::default()
    };

    let mut dst = Vec::new();
    BrotliCompress(&mut &src[..], &mut dst, &params)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;

    Ok(PyBytes::new(py, &dst))
}

/// Brotli decompress bytes.
///
/// Decompresses until the end of the stream or, if a size is given, until that many bytes are decompressed. The size
/// limits the memory use for data that isn't trusted, as a few bytes can decompress to many megabytes.
///
/// Anything after the end of the stream is ignored.
///
/// Unlike the Python implementation, this function does not support streaming decompression
/// (i.e. reading from a file-like object). It also decodes ahead, so it can raise an error for a stream that is
/// invalid after the requested size.
///
/// Args:
///     src: Bytes to decompress.
///     size: The maximum number of bytes to decompress.
///
/// Returns:
///     The decompressed data.
///
#[pyfunction]
#[pyo3(signature = (src, size=None))]
fn decompress(py: Python<'_>, src: Buffer, size: Option<isize>) -> PyResult<Bound<'_, PyBytes>> {
    let size = usize::try_from(size.unwrap_or(isize::MAX))
        .map_err(|_| PyValueError::new_err("Invalid Brotli size"))?;

    let mut state = BrotliState::new(
        StandardAlloc::default(),
        StandardAlloc::default(),
        StandardAlloc::default(),
    );
    let mut available_in = src.len();
    let mut input_offset = 0;
    let mut total_out = 0;

    let mut dst = Vec::new();
    let mut buffer = vec![0; OUTPUT_BUFFER_SIZE.min(size)];

    while dst.len() < size {
        let mut available_out = buffer.len().min(size - dst.len());
        let mut output_offset = 0;
        let result = BrotliDecompressStream(
            &mut available_in,
            &mut input_offset,
            &src,
            &mut available_out,
            &mut output_offset,
            &mut buffer,
            &mut total_out,
            &mut state,
        );
        dst.extend_from_slice(&buffer[..output_offset]);

        match result {
            BrotliResult::NeedsMoreOutput => {}
            BrotliResult::ResultSuccess => break,
            // What comes after the requested size doesn't matter
            _ if dst.len() == size => break,
            // The decoder can have more output than fits in the buffer
            BrotliResult::NeedsMoreInput if output_offset > 0 => {}
            BrotliResult::NeedsMoreInput => {
                return Err(PyValueError::new_err("Truncated Brotli stream"));
            }
            BrotliResult::ResultFailure => {
                return Err(PyValueError::new_err("Invalid Brotli stream"));
            }
        }
    }

    Ok(PyBytes::new(py, &dst))
}

pub fn create_submodule(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let submodule = PyModule::new(m.py(), "brotli")?;
    submodule.add_function(wrap_pyfunction!(compress, m)?)?;
    submodule.add_function(wrap_pyfunction!(decompress, m)?)?;
    m.add_submodule(&submodule)
}
