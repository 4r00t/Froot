use std::collections::BTreeMap;

use crate::module::{Module, ModuleMeta};

/// Explicit module registry, keyed by module id.
#[derive(Default)]
pub struct ModuleRegistry {
    modules: BTreeMap<String, Box<dyn Module>>,
}

impl ModuleRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, module: Box<dyn Module>) {
        let id = module.meta().id;
        self.modules.insert(id, module);
    }

    pub fn get(&self, id: &str) -> Option<&dyn Module> {
        self.modules.get(id).map(|module| module.as_ref())
    }

    pub fn contains(&self, id: &str) -> bool {
        self.modules.contains_key(id)
    }

    pub fn list(&self) -> Vec<ModuleMeta> {
        self.modules.values().map(|module| module.meta()).collect()
    }
}
