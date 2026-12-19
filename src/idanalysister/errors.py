"""Configuration errors may reach the caller. Analysis failures carry diagnostics."""


class IdanalysisterError(Exception):
    """Base class for framework errors."""


class DecodeError(IdanalysisterError):
    """Instruction decoding failed for a given address."""


class AdapterError(IdanalysisterError):
    """An `adapters.ida_port.IdaPort` call failed or returned inconsistent data."""


class ResolutionBudgetExceeded(IdanalysisterError):
    """A backward/forward walk exceeded its configured step/block/time budget."""


class ConventionError(IdanalysisterError):
    """A calling convention could not be constructed or applied."""
