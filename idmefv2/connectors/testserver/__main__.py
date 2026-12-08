'''
A HTTP server for testing
'''
import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
import json
import logging
import ssl
import jsonschema
import referencing.exceptions
from idmefv2.exceptions import SerializationError
from idmefv2.message import Message, SerializedMessage


class IDMEFv2RequestHandler(BaseHTTPRequestHandler):
    '''
    A sub-class of BaseHTTPRequestHandler handling HTTP requests
    '''
    def _response(self, status: int, response_data:str | None =None):
        '''
        Sends the HTTP response

        Args:
            status (int): status to respond
            response_data (str | None, optional): content of response. Defaults to None.
        '''
        self.send_response(status)
        if response_data is None:
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        out = response_data.encode('utf-8')
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Content-Length', len(out))
        self.end_headers()
        self.wfile.write(out)
        self.wfile.flush()

    def _schema_error(self, post_data: bytes) -> str | None:
        '''
        Validates content with jsonschema against the --schema file

        Returns:
            str | None: the first error message, None if content is valid
        '''
        try:
            message = json.loads(post_data)
        except ValueError as e:
            return f"Invalid JSON: {e}\n"
        try:
            error = next(self.server.validator.iter_errors(message), None)
        except referencing.exceptions.Unresolvable as e:
            return f"Unresolvable $ref: {e.ref}\n"
        return None if error is None else error.message + '\n'

    # pylint: disable=invalid-name
    def do_GET(self):
        '''
        Handles a HTTP GET
        '''
        self._response(501)

    # pylint: disable=invalid-name, broad-exception-caught
    def do_POST(self):
        '''
        Handles a HTTP POST:
        - read content
        - logs the request
        - with --schema, validates it with jsonschema against the schema file and
          responds 200 if message is OK, 400 if not
        - otherwise, unserialize it as IDMEFv2 message and validate it
          and responds 200 if message is OK, 500 if not
        '''
        content_length = int(self.headers['Content-Length'])
        post_data = self.rfile.read(content_length)
        logging.info("POST request\nPath: %s\nHeaders:\n%s\nBody:\n%s\n",
                str(self.path), str(self.headers), post_data.decode('utf-8'))
        if self.server.validator is not None:
            error = self._schema_error(post_data)
            if error is None:
                self._response(200)
            else:
                logging.error(error)
                self._response(400, error)
            return
        status = 200
        response_data = None
        try:
            payload = SerializedMessage('application/json', post_data)
            Message.unserialize(payload)
        except jsonschema.exceptions.ValidationError as e:
            logging.error(e.message)
            status = 500
            response_data = e.message + '\n'
        except SerializationError as e:
            e = e.__cause__
            if isinstance(e, json.JSONDecodeError):
                context = 16
                status = 500
                response_data = f"Invalid JSON: {e.msg}\n"
                # Extract the line containing the error
                line = e.doc.split('\n')[e.lineno - 1]
                # Show the problematic character with context
                start = max(0, e.colno - 1 - context)
                end = min(len(line), e.colno - 1 + context)
                context_str = line[start:end]
                position_description = f"Line {e.lineno}: "
                pointer = '^' + ' ' * (e.colno - 1 - start)
                pointer = f"{' ' * (len(position_description) + e.colno - 1)}" + pointer
                response_data += f"Line {e.lineno}: {context_str}\n"
                response_data += f"{pointer}\n"
                logging.error(response_data)
            else:
                logging.error(str(e))
                status = 500
        except ModuleNotFoundError as e:
            logging.error(str(e))
            response_data = f"Module not found: {e.name}\n"
            status = 500
        except Exception as e:
            logging.error(str(e))
            status = 500
        self._response(status, response_data)

class KeepAliveRequestHandler(IDMEFv2RequestHandler):
    '''
    HTTP/1.1 with persistent connections, as transport-07 section 4.3 asks, over TLS
    '''
    protocol_version = 'HTTP/1.1'
    timeout = 10

    def setup(self):
        super().setup()
        # here, in the thread of this connection, so that an idle client blocks no other
        self.connection.do_handshake()

def parse_options():
    '''
    Parse command line options
    '''
    parser = argparse.ArgumentParser(description='Run a HTTP server validating IDMEFv2 messages')
    parser.add_argument('-p', '--port',
                        help='port to listen on', type=int, default=8888, dest='port')
    parser.add_argument('-l', '--log-level',
                        help='set log level', default='INFO', dest='log_level')
    parser.add_argument('-s', '--schema',
                        help='validate with jsonschema against this JSON schema file',
                        dest='schema')
    parser.add_argument('--tls-cert', help='serve TLS 1.3 only, with this certificate (PEM)',
                        dest='tls_cert')
    parser.add_argument('--tls-key', help='private key of --tls-cert, if not in its file (PEM)',
                        dest='tls_key')
    parser.add_argument('--tls-ca', help='require a client certificate issued by this CA (PEM)',
                        dest='tls_ca')
    options = parser.parse_args()
    if (options.tls_cert is None) != (options.tls_ca is None):
        parser.error('--tls-cert and --tls-ca go together')
    if options.tls_key is not None and options.tls_cert is None:
        parser.error('--tls-key needs --tls-cert')
    return options

def make_server(options) -> HTTPServer:
    '''
    Creates the HTTP server, with the validator of the --schema file if any, serving mutual
    TLS 1.3 with --tls-cert
    '''
    server_address = ('', options.port)
    if options.tls_cert is None:
        httpd = HTTPServer(server_address, IDMEFv2RequestHandler)
    else:
        # threads, so that a persistent connection does not block the others
        httpd = ThreadingHTTPServer(server_address, KeepAliveRequestHandler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_cert_chain(options.tls_cert, options.tls_key)
        context.load_verify_locations(options.tls_ca)
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True,
                                           do_handshake_on_connect=False)
    httpd.validator = None
    if options.schema:
        with open(options.schema, encoding='utf-8') as f:
            schema = json.load(f)
        httpd.validator = jsonschema.validators.validator_for(schema)(schema)
    return httpd

def _main():
    options = parse_options()

    logging.basicConfig(level=options.log_level)

    httpd = make_server(options)

    logging.info('HTTP server listening on %d', options.port)
    try:
        httpd.serve_forever()
    except:
        httpd.server_close()
        logging.info('HTTP server stopped')
        raise

if __name__ == '__main__':
    _main()
