class ClientException(Exception):
    pass


class ClientError(ClientException):
    pass


class AuthorizeError(ClientException):
    pass


class UnsupportedForm(ClientError):
    """The router explicitly rejected the form with no such callback."""
