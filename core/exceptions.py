#/exceptions.py
class IoNBaseException(Exception):
    """Base exception for IoNspecter"""
    pass


class ExtractionError(IoNBaseException):
    """Raised when firmware extraction fails"""
    pass


class DetectionError(IoNBaseException):
    """Raised when static analysis fails"""
    pass


class EmulatorError(IoNBaseException):
    """Raised when dynamic analysis fails"""
    pass
