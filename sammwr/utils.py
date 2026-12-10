import struct
import binascii
from cryptography import x509
import re
import io
import xml.etree.ElementTree as ET
from datetime import datetime, UTC

def cert_key_prov_info(s):
    offset_to_container_name, offset_to_provider_name, provider_type, \
        flags, _, _, key_specification = struct.unpack("iiiiiii", s[:7*4])
    container_name = s[offset_to_container_name:offset_to_provider_name].decode('utf-16').strip('\0')
    provider_name = s[offset_to_provider_name:].decode('utf-16').strip('\0')
    return (provider_type, flags, key_specification, provider_name, container_name)


class CertBlob:
    '''Certificate info taken from:
    https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpef/e051aba9-c9df-4f82-a42a-c13012c9d381
    '''
    PropertyTransform = {
        2: lambda x: cert_key_prov_info(x),
        3: lambda x: binascii.hexlify(x).upper(),
        4: lambda x: binascii.hexlify(x).upper(),
        6: lambda x: int(x),
        9: lambda x: x,
        11: lambda x: x.decode('utf-16').strip('\0'),
        13: lambda x: x.decode('utf-16').strip('\0'),
        15: lambda x: binascii.hexlify(x).upper(),
        19: lambda x: True,
        20: lambda x: binascii.hexlify(x).upper(),
        21: lambda x: x.decode('utf-16').strip('\0'),
        22: lambda x: x,
        24: lambda x: binascii.hexlify(x).upper(),
        25: lambda x: binascii.hexlify(x).upper(),
        24: lambda x: binascii.hexlify(x).upper(),
        27: lambda x: x,
        28: lambda x: binascii.hexlify(x).upper(),
        29: lambda x: binascii.hexlify(x).upper(),
        32: lambda x: x509.load_der_x509_certificate(x),
        71: lambda x: x.decode('utf-16').strip('\0'),
        87: lambda x: struct.unpack("iiiii", x[:20]) + (x[20:].decode('utf-16').split('\0'),),
        89: lambda x: x.decode('utf-16').strip('\0')
    }
    PropertyName = {
        2: 'key_prov_info',
        3: 'sha1_hash',
        4: 'md5_hash',
        6: 'key_spec',
        9: 'enhkey_usage',
        11: 'friendly_name',
        13: 'description',
        15: 'signature_hash',
        19: 'disabled',
        20: 'key_identifier',
        21: 'auto_enroll',
        22: 'pubkey_alg_para',
        24: 'issuer_public_key_md5_hash',
        25: 'subject_public_key_md5_hash',
        27: 'date_stamp',
        28: 'issuer_serial_number_md5_hash',
        29: 'subject_name_md5_hash',
        32: 'certificate'
    }

    def __init__(self, s):
        if not isinstance(s, bytes):
            raise TypeError("Invalid input type. Must be 'bytes'.")

        self.cert_data={}
        while len(s):
            PropertyID, _, Length = struct.unpack("iii", s[:12])
            Value = self.PropertyTransform.get(PropertyID, lambda x:x)(s[12:12+Length])
            _ = self.cert_data.setdefault(self.PropertyName.get(PropertyID, str(PropertyID)), Value)
            s = s[12+Length:]

        if "certificate" not in self.cert_data:
            return

        self.cert_data_init()

    def cert_data_init(self):
        self.cert_data.setdefault('friendly_name', self.get_friendly_name())

        for i in self.cert_data['certificate'].extensions:
            name = f"{i.value.oid.dotted_string}"
            for method in dir(i.value):
                if method[0] == "_": continue
                if method == "oid": continue
                try:
                    prop = getattr(i.value, method)
                except:
                    continue
                try:
                    _ = iter(prop)
                    continue
                except:
                    pass
                if prop.__class__.__name__ == "method": continue
                name2 = f"{name}_{method}"
                if isinstance(prop, x509.ObjectIdentifier):
                    prop = prop.dotted_string
                self.cert_data.setdefault(name2, prop)

    def has_property(self, key):
        return key in self.cert_data

    def get_friendly_name(self):
        cert = self.cert_data['certificate']
        # Extract friendly name from subject
        subject = cert.subject
        if isinstance(subject, x509.name.Name) and len(subject.rdns) > 0:
            _, _, fn = subject.rdns[0].rfc4514_string().partition("=")
            if len(fn) > 0: 
                return fn

        # Extract friendly name from SAN
        try:
            exts = cert.extensions
            san = exts.get_extension_for_oid(x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            san_list = list(map(lambda x: x.value, san.value))
            return san_list[0]
        except:
            pass

        return self.cert_data.get('sha1_hash').decode('utf-8')

    @property
    def common_name(self):
        subject = self.cert_data['certificate'].subject
        if isinstance(subject, x509.name.Name) and len(subject.rdns) > 0:
            _, _, fn = subject.rdns[0].rfc4514_string().partition("=")
            if len(fn) > 0: 
                return fn
        return ""

    @property
    def not_valid_after(self):
        return self.cert_data['certificate'].not_valid_after_utc.timestamp() * 1000

    @property
    def subject(self):
        return self.cert_data['certificate'].subject.rfc4514_string()

    @property
    def subject_alternative_name(self):
        try:
            san = self.cert_data['certificate'].extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            return list(map(lambda x: x.value, san.value))
        except:
            pass
        return []

    @property
    def issuer(self):
        return self.cert_data['certificate'].issuer.rfc4514_string()

    @property
    def sha1_hash(self):
        return self.cert_data.get('sha1_hash', '')

    @property
    def sslcertkeyname(self):
        return self.cert_data['friendly_name']

    @property
    def ssldaystoexpire(self):
        return (self.cert_data['certificate'].not_valid_after_utc - datetime.now(UTC)).days

    def __getattr__(self, key):
        try:
            return self.cert_data[key]
        except:
            pass

        raise AttributeError("Attribute %s not defined" % key)



def hexdump(binstring):
   for pos in range(len(binstring)):
      if pos % 16 == 0:
         print('')
         print('%04x   ' % pos, end='')
      elif pos % 8 == 0:
         print('   ', end='')
      print("%02x " % binstring[pos], end='')
   print('')

def tagns(tag):
    if "{" not in tag:
        return None, tag
    tagmatch = re.match(r"\{(.+)\}(.+)", tag)
    if tagmatch is None:
        raise TypeError(f"Invalid xml tag {tag}")
    return tagmatch.group(1), tagmatch.group(2)

def get_xml_namespaces(response_text):
    """
    Extracts all declared namespaces from an XML file.

    Args:
        xml_file_path (str): The path to the XML file.

    Returns:
        dict: A dictionary where keys are namespace prefixes (or an empty string for the default namespace)
              and values are the corresponding namespace URIs.
    """
    f=io.StringIO(response_text)
    namespaces = {}
    for event, node in ET.iterparse(f, events=['start-ns']):
        prefix, uri = node
        namespaces[prefix] = uri
    return namespaces
