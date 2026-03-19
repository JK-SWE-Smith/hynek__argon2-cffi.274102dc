# SPDX-License-Identifier: MIT

from __future__ import annotations

import platform
import sys

from dataclasses import dataclass

from .exceptions import InvalidHashError, UnsupportedParametersError
from .low_level import Type


NoneType = type(None)


def _check_types(**kw: tuple[object, type | tuple[type, ...]]) ->(str | None):
    """
    Check each ``name: (value, types)`` in *kw*.

    Returns a human-readable string of all violations or `None``.
    """
    violations = []
    
    for name, (value, expected_types) in kw.items():
        # Normalize to tuple for consistent handling
        if not isinstance(expected_types, tuple):
            expected_types = (expected_types,)
        
        # Check if value is an instance of the expected type(s)
        if not isinstance(value, expected_types):
            # Format the expected types for the error message
            if len(expected_types) == 1:
                type_str = expected_types[0].__name__
            else:
                type_str = " or ".join(t.__name__ for t in expected_types)
            
            violations.append(f"{name} must be {type_str}, got {type(value).__name__}")
    
    if violations:
        return "; ".join(violations)
    return None


def _is_wasm() -> bool:
    return sys.platform == "emscripten" or platform.machine() in [
        "wasm32",
        "wasm64",
    ]


def _decoded_str_len(length: int) -> int:
    """
    Compute how long an encoded string of length *l* becomes.
    """
    rem = length % 4

    if rem == 3:
        last_group_len = 2
    elif rem == 2:
        last_group_len = 1
    else:
        last_group_len = 0

    return length // 4 * 3 + last_group_len


@dataclass
class Parameters:
    """
    Argon2 hash parameters.

    See :doc:`parameters` on how to pick them.

    Attributes:
        type: Hash type.

        version: Argon2 version.

        salt_len: Length of the salt in bytes.

        hash_len: Length of the hash in bytes.

        time_cost: Time cost in iterations.

        memory_cost: Memory cost in kibibytes.

        parallelism: Number of parallel threads.

    .. versionadded:: 18.2.0
    """

    type: Type
    version: int
    salt_len: int
    hash_len: int
    time_cost: int
    memory_cost: int
    parallelism: int

    __slots__ = (
        "hash_len",
        "memory_cost",
        "parallelism",
        "salt_len",
        "time_cost",
        "type",
        "version",
    )


_NAME_TO_TYPE = {"argon2id": Type.ID, "argon2i": Type.I, "argon2d": Type.D}
_REQUIRED_KEYS = sorted(("v", "m", "t", "p"))


def extract_parameters(hash: str) -> Parameters:
    """
    Extract parameters from an encoded *hash*.

    Args:
        hash: An encoded Argon2 hash string.

    Returns:
        The parameters used to create the hash.

    .. versionadded:: 18.2.0
    """
    # Split by '$' and filter out empty strings
    parts = [p for p in hash.split("$") if p]

    # Minimum parts: algo, version, params, salt, hash
    if len(parts) < 5:
        raise InvalidHashError("Invalid hash: not enough parts")

    # First part is the algorithm name (e.g., "argon2id")
    algo = parts[0].lower()
    if algo not in _NAME_TO_TYPE:
        raise InvalidHashError(f"Invalid hash: unknown algorithm '{algo}'")

    # Second part is the version (e.g., "v=19")
    version_str = parts[1]
    if not version_str.startswith("v="):
        raise InvalidHashError("Invalid hash: version not found")
    try:
        version = int(version_str[2:])
    except ValueError:
        raise InvalidHashError("Invalid hash: invalid version number")

    # Third part is the parameters (e.g., "m=65536,t=3,p=4")
    params_str = parts[2]
    params = {}
    for param in params_str.split(","):
        key_value = param.split("=")
        if len(key_value) != 2:
            raise InvalidHashError("Invalid hash: malformed parameters")
        key, value = key_value
        try:
            params[key] = int(value)
        except ValueError:
            raise InvalidHashError(f"Invalid hash: invalid {key} value")

    # Check required keys are present
    for required_key in _REQUIRED_KEYS:
        if required_key not in params:
            raise InvalidHashError(f"Invalid hash: missing required parameter '{required_key}'")

    # Fourth part is the salt (base64 encoded)
    salt_b64 = parts[3]
    salt_len = _decoded_str_len(len(salt_b64))

    # Fifth part is the hash (base64 encoded)
    hash_b64 = parts[4]
    hash_len = _decoded_str_len(len(hash_b64))

    return Parameters(
        type=_NAME_TO_TYPE[algo],
        version=version,
        salt_len=salt_len,
        hash_len=hash_len,
        time_cost=params["t"],
        memory_cost=params["m"],
        parallelism=params["p"],
    )


def validate_params_for_platform(params: Parameters) -> None:
    """
    Validate *params* against current platform.

    Args:
        params: Parameters to be validated

    Returns:
       None
    """
    if _is_wasm() and params.parallelism != 1:
        msg = "In WebAssembly environments `parallelism` must be 1."
        raise UnsupportedParametersError(msg)
