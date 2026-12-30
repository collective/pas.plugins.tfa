from plone.restapi.deserializer import json_body
from plone.restapi.exceptions import DeserializationError
from zExceptions import BadRequest


def json_object(request):
    """The JSON body as a dict; a 400 response for invalid JSON, or JSON
    that is not an object, instead of an error further on."""
    try:
        data = json_body(request)
    except DeserializationError as error:
        raise BadRequest(str(error))
    if not isinstance(data, dict):
        raise BadRequest("The body must be a JSON object.")
    return data
