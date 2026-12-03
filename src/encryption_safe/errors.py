class EncryptionSafeError(Exception):
    """Base class for errors that stop the tool with a clear message."""


class ConfigError(EncryptionSafeError):
    """A configuration value from the environment is invalid."""


class DomainListError(EncryptionSafeError):
    """The domain list file is malformed."""


class ProbeError(EncryptionSafeError):
    """A network probe could not produce a measurement.

    Causes: timeout, DNS failure, refused connection, or unparsable output.

    The scanner records it as a grey "could not measure" result for that check only.
    """
