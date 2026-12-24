# (C) Copyright 2026 Hewlett Packard Enterprise Development LP.
# Apache License 2.0

from pyaoscx.exceptions.generic_op_error import GenericOperationError


class CheckpointNameConflictError(GenericOperationError):
    """
    Raised when the switch rejects a new checkpoint because the requested name
    is already in use and no identical checkpoint exists.
    """

    base_msg = "CHECKPOINT NAME CONFLICT"
