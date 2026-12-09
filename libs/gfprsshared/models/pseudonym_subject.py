"""
The subject both the reversible and the irreversible pseudonym are computed over:

    subject = "<personal_id>|<recipient type>:<recipient identifier>|<recipient scope>"

For an OIN recipient this is "<personal_id>|oin:<OIN>|<recipient scope>", as before the external ids
(gfmodules-coordination-private#1202), so its pseudonyms do not change.
"""

from gfprsshared.models.oin import RECIPIENT_ORGANIZATION_PREFIX, Oin
from gfprsshared.models.personal_id import PersonalId

DELIMITER = "|"


def recipient_organization(recipient: ExternalId) -> str:
    return recipient.value


def pseudonym_subject(
    personal_id: PersonalId, recipient: ExternalId, recipient_scope: str
) -> bytes:
    """Raises ValueError if the scope contains the delimiter, which would break
    splitting the subject."""
    if DELIMITER in recipient_scope:
        raise ValueError(f"recipient scope must not contain '{DELIMITER}'")
    return DELIMITER.join(
        (personal_id.as_str(), recipient_organization(recipient), recipient_scope)
    ).encode()
