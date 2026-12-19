"""Per-argument type declaration — the user-facing way to say "argument i
is a string pointer" (requirement 3.2), binding a `postproc.PostProcessorChain`
to an argument index.
"""

from idanalysister.typespec.data import AggregateValue, DataType

__all__ = ["AggregateValue", "DataType"]
