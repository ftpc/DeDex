//! Optional PyO3 native Python module (`import dedex`) for RAA integration.

use std::path::Path;

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;

use crate::RaaBridge;

#[pyfunction]
fn open_package_json(path: &str) -> PyResult<String> {
    RaaBridge::open_package_json(Path::new(path))
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
fn decompile_class_json(path: &str, class_descriptor: &str) -> PyResult<String> {
    RaaBridge::decompile_class_json(Path::new(path), class_descriptor)
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pymodule]
fn dedex(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(open_package_json, m)?)?;
    m.add_function(wrap_pyfunction!(decompile_class_json, m)?)?;
    Ok(())
}
