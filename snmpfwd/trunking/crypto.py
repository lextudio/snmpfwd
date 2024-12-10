#
# This file is part of snmpfwd software.
#
# Copyright (c) 2014-2019, Ilya Etingof <etingof@gmail.com>
# License: https://www.pysnmp.com/snmpfwd/license.html
#
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend


class AESCipher(object):
    @staticmethod
    def pad(data, block_size=128):
        padder = padding.PKCS7(block_size).padder()
        padded_data = padder.update(data) + padder.finalize()
        return padded_data

    @staticmethod
    def unpad(data, block_size=128):
        unpadder = padding.PKCS7(block_size).unpadder()
        unpadded_data = unpadder.update(data) + unpadder.finalize()
        return unpadded_data

    def encrypt(self, key, raw):
        raw = self.pad(raw)
        iv = Random.new().read(algorithms.AES.block_size // 8)
        cipher = Cipher(algorithms.AES(key.encode('iso-8859-1')), modes.CBC(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        return iv + encryptor.update(raw) + encryptor.finalize()

    def decrypt(self, key, enc):
        iv = enc[:16]
        cipher = Cipher(algorithms.AES(key.encode('iso-8859-1')), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        return self.unpad(decryptor.update(enc[16:]) + decryptor.finalize())

encrypt = AESCipher().encrypt
decrypt = AESCipher().decrypt
