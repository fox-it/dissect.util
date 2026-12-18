use pyo3::prelude::*;

mod brotli;
mod lz4;
mod lzo;

pub fn create_submodule(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let submodule = PyModule::new(m.py(), "compression")?;
    brotli::create_submodule(&submodule)?;
    lz4::create_submodule(&submodule)?;
    lzo::create_submodule(&submodule)?;
    m.add_submodule(&submodule)
}
