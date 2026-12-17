class ClientException(Exception):
    pass


class ClientError(ClientException):
    pass


class AuthorizeError(ClientException):
    pass


class SessionExpired(ClientError):
    """The router explicitly reported that the authenticated session expired."""
