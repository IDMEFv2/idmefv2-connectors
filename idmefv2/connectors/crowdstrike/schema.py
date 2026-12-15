'''
Validation of IDMEFv2 messages against a JSON schema file
'''
import json
from pathlib import Path
from jsonschema.validators import validator_for
import referencing.exceptions

# IDMEFv2/09/IDMEFv2.schema of https://github.com/IDMEFv2/IDMEFv2-Drafts-IETF at commit
# cf4a5ec31574b1bd48929b6e9b2829f24f27ce72, sha256
# 8ca47c4966b91c7db45443afe50f205dac9850906460aa4d236e99b639dbbda2
DEFAULT_SCHEMA = Path(__file__).parent / 'schemas' / 'IDMEFv2-09.schema.json'


class Validator:
    '''
    Validates messages with the validator of the JSON schema draft the schema file declares
    '''
    def __init__(self, path: str | Path = DEFAULT_SCHEMA):
        '''
        Args:
            path (str | Path, optional): schema file. Defaults to DEFAULT_SCHEMA.
        '''
        self.path = path
        with open(path, encoding='utf-8') as f:
            schema = json.load(f)
        cls = validator_for(schema)
        cls.check_schema(schema)
        self._validator = cls(schema)

    def errors(self, message: dict) -> list[str]:
        '''
        Validates a message. A $ref of the schema that does not resolve ends the
        validation with an error, not an exception.

        Args:
            message (dict): the message

        Returns:
            list[str]: "<json path>: <message>" for each error, empty if the message is valid
        '''
        found = []
        try:
            for error in self._validator.iter_errors(message):
                found.append(f'{error.json_path}: {error.message}')
        except referencing.exceptions.Unresolvable as e:
            found.append(f'$: unresolvable $ref {e.ref} in {self.path}')
        return found

    def require(self, probes: list[dict]):
        '''
        Checks that the schema accepts every probe message

        Args:
            probes (list[dict]): the messages

        Raises:
            ValueError: naming every probe the schema rejects, with its errors
        '''
        rejected = [f'{json.dumps(probe)}: {errors}'
                    for probe in probes if (errors := self.errors(probe))]
        if rejected:
            raise ValueError(f'{self.path} rejects {len(rejected)} probe message(s):\n'
                             + '\n'.join(rejected))
