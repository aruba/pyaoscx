# (C) Copyright 2026 Hewlett Packard Enterprise Development LP.
# Apache License 2.0

from pyaoscx.exceptions.generic_op_error import GenericOperationError


class DuplicateCheckpointError(GenericOperationError):
    """
    Raised when the switch rejects a new checkpoint because a checkpoint with
    identical content already exists under another name.

    :ivar identical_checkpoint: Name of the identical checkpoint, or None if
        it could not be determined.
    """

    base_msg = "DUPLICATE CHECKPOINT"

    def __init__(self, *args, identical_checkpoint=None):
        super().__init__(*args)
        self.identical_checkpoint = identical_checkpoint
