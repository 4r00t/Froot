"""Module registry & dependency resolver (DESIGN.md §2.2).

The registry auto-discovers modules under any given package (e.g.
`froot.domains.ad.modules`, `froot.domains.web.modules`), validates their
metadata (e.g. destructive modules really do override dry_run), and answers
"what can run now given current capabilities?" — the mechanism behind
`froot <group> all` and future attack-path automation.

This registry is domain-agnostic on purpose: it knows nothing about AD or
web, only about `Module` metadata. Each domain owns its own module package
and calls `discover()` on it from its own CLI wiring — see
froot/domains/ad/cli/__init__.py and froot/domains/web/cli/__init__.py.
"""
from __future__ import annotations

import importlib
import pkgutil
from typing import Iterable, Iterator

from froot.core.module import Impact, Module, Phase


class RegistryError(Exception):
    pass


class ModuleRegistry:
    def __init__(self) -> None:
        self._modules: dict[str, Module] = {}

    # -- registration ---------------------------------------------------
    def register(self, module: Module) -> None:
        if module.id in self._modules:
            raise RegistryError(f"duplicate module id: {module.id}")
        self._validate(module)
        self._modules[module.id] = module

    @staticmethod
    def _validate(module: Module) -> None:
        if module.impact is not Impact.READ_ONLY:
            # Force the dry_run override check by seeing whether the
            # subclass actually redefines dry_run.
            if type(module).dry_run is Module.dry_run:
                raise RegistryError(
                    f"module '{module.id}' is {module.impact.value} but does not "
                    "override dry_run() — refusing to register (DESIGN.md §8)"
                )

    def discover(self, package: str) -> None:
        """Import every submodule under `package`, which triggers each
        module file's self-registration (see modules/__init__.py convention:
        each module file calls `registry.register(MyModule())` at import
        time via `froot.core.registry.default_registry`). Calling this twice
        with two different domains' packages (once per domain) is how AD and
        web modules end up sharing one process-wide registry without either
        domain importing the other."""
        pkg = importlib.import_module(package)
        for _finder, name, is_pkg in pkgutil.walk_packages(pkg.__path__, pkg.__name__ + "."):
            importlib.import_module(name)

    # -- lookup -----------------------------------------------------------
    def get(self, module_id: str) -> Module:
        try:
            return self._modules[module_id]
        except KeyError as exc:
            raise RegistryError(f"no such module: {module_id}") from exc

    def all(self) -> Iterator[Module]:
        return iter(self._modules.values())

    def by_phase(self, phase: Phase) -> list[Module]:
        return [m for m in self._modules.values() if m.phase is phase]

    def group_names(self) -> list[str]:
        return sorted({m.phase.value for m in self._modules.values()})

    def actions_in_group(self, phase: Phase) -> list[str]:
        """The leaf action name used on the CLI, e.g. 'enum.ldap.users' -> 'ldap-users'."""
        return sorted(m.id.split(".", 1)[1].replace(".", "-") for m in self.by_phase(phase))

    def resolve_runnable(self, phase: Phase, available_capabilities: Iterable[str]) -> list[Module]:
        """Modules in `phase` that are READ_ONLY (safe for `all`) and whose
        `requires` are satisfied by the given capability set."""
        caps = set(available_capabilities)
        return [
            m
            for m in self.by_phase(phase)
            if m.impact is Impact.READ_ONLY and m.satisfied_by(caps)
        ]


# Process-wide default registry that module files register themselves into
# at import time, mirroring a plugin-loading convention (each module calls
# `from froot.core.registry import default_registry` then
# `default_registry.register(MyModule())`).
default_registry = ModuleRegistry()
