import pytest

from froot.core.module import Finding, Impact, Module, ModuleContext, ModuleResult, Phase
from froot.core.registry import ModuleRegistry, RegistryError


class _DummyReadOnly(Module):
    id = "enum.dummy.readonly"
    phase = Phase.ENUM
    impact = Impact.READ_ONLY

    def run(self, ctx: ModuleContext) -> ModuleResult:
        return ModuleResult(findings=[Finding(summary="ok")])


class _DummyDestructiveNoOverride(Module):
    id = "dominance.dummy.destructive"
    phase = Phase.DOMINANCE
    impact = Impact.DESTRUCTIVE

    def run(self, ctx: ModuleContext) -> ModuleResult:
        return ModuleResult()


class _DummyDestructiveWithOverride(Module):
    id = "dominance.dummy.destructive2"
    phase = Phase.DOMINANCE
    impact = Impact.DESTRUCTIVE

    def run(self, ctx: ModuleContext) -> ModuleResult:
        return ModuleResult()

    def dry_run(self, ctx: ModuleContext) -> ModuleResult:
        return ModuleResult(findings=[Finding(summary="would do destructive thing")])


def test_register_and_lookup():
    reg = ModuleRegistry()
    reg.register(_DummyReadOnly())
    assert reg.get("enum.dummy.readonly").id == "enum.dummy.readonly"


def test_duplicate_registration_rejected():
    reg = ModuleRegistry()
    reg.register(_DummyReadOnly())
    with pytest.raises(RegistryError):
        reg.register(_DummyReadOnly())


def test_destructive_module_without_dry_run_override_rejected():
    reg = ModuleRegistry()
    with pytest.raises(RegistryError):
        reg.register(_DummyDestructiveNoOverride())


def test_destructive_module_with_dry_run_override_accepted():
    reg = ModuleRegistry()
    reg.register(_DummyDestructiveWithOverride())
    assert reg.get("dominance.dummy.destructive2")


def test_resolve_runnable_only_includes_read_only_with_satisfied_requirements():
    reg = ModuleRegistry()

    class NeedsCap(Module):
        id = "enum.dummy.needscap"
        phase = Phase.ENUM
        impact = Impact.READ_ONLY
        requires = ("SOME_CAP",)

        def run(self, ctx):
            return ModuleResult()

    reg.register(_DummyReadOnly())
    reg.register(NeedsCap())

    runnable_without_cap = reg.resolve_runnable(Phase.ENUM, [])
    assert [m.id for m in runnable_without_cap] == ["enum.dummy.readonly"]

    runnable_with_cap = reg.resolve_runnable(Phase.ENUM, ["SOME_CAP"])
    assert {m.id for m in runnable_with_cap} == {"enum.dummy.readonly", "enum.dummy.needscap"}
