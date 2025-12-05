import hmac
import hashlib
import base64


static_fields = ("INPUT_EMAIL", "INPUT_TEXT")

def fetch_body(raw_body: dict) -> dict:
    values_dict = {}

    values_dict["event_id"] = raw_body.get("eventId", "")
    values_dict["created_at"] = raw_body.get("createdAt", "")

    data_dict: dict = raw_body.get("data", {})

    values_dict["form_id"] = data_dict.get("formId", "")

    for field in data_dict.get("fields", []):
        field_type = field.get("type", "")
        label = field.get("label", "")

        if field_type in static_fields:
            values_dict[label] = field.get("value", "")

        elif field_type == "DROPDOWN":
            value_id = field.get("value", "")[0]

            options_fields = field.get("options", [])
            for option in options_fields:
                if option.get("id", "") == value_id:
                    value = option.get("text", "")
                    
            values_dict[label] = value

    return values_dict


def is_signiture_valid(signing_secret: bytes, payload: bytes, received_signature: str) -> bool:
    """
    Verify Tally webhook signature.

    Args:
        signing_secret: bytes of your Tally signing secret
        payload: bytes of the raw request body
        received_signature: string from 'tally-signature' header

    Returns:
        True if the signature matches, False otherwise
    """
    digester = hmac.new(signing_secret, payload, hashlib.sha256)

    calculated_signature = base64.b64encode(digester.digest()).decode()
    return calculated_signature == received_signature