from sammwr.registry import HKEY_LOCAL_MACHINE, CIM_RegistryKey
from sammwr.utils import CertBlob
import re
from datetime import datetime, UTC
from cryptography.x509 import NameOID, ExtensionOID
import logging

log = logging.getLogger(__name__)

class WRCertificates:
	def __init__(self, *args, **kwargs):
		self.path='SOFTWARE\\Microsoft\\SystemCertificates\\MY\\Certificates'
		if "properties" in kwargs:
			self.properties = kwargs.pop("properties")
		else:
			self.properties = [
				'not_valid_after',
				'friendly_name',
				'common_name',
				'subject',
				'subject_alternative_name',
				'issuer',
				'sha1_hash',
				'sslcertkeyname',
				'ssldaystoexpire'
			]
		try:
			props = kwargs.pop("properties")
		except:
			pass

		self.cert_keys=CIM_RegistryKey(HKEY_LOCAL_MACHINE, self.path, **kwargs)

	def __iter__(self):
		self._iter = iter(self.cert_keys.children)
		return self

	def __next__(self):
		while True:
			cert = next(self._iter)
			try:
				cb = CertBlob(cert.getvalue('Blob').value)
			except Exception as e:
				log.warning("Ignoring certificate: %s", str(e))
				continue
			if not cb.has_property('disabled'):
				break
		out = {}
		for p in self.properties:
			try:
				out[p] = getattr(cb, p)
			except:
				pass

		return out
