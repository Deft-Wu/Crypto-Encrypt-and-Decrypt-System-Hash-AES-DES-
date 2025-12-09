package crypto;

import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

public class SymmetricCrypto {
    private static final String AES_ALGORITHM = "AES";
    private static final String DES_ALGORITHM = "DES";
    private static final String TRANSFORMATION = "%s/ECB/PKCS5Padding"; // 加密模式

    // 生成对称密钥
    public static SecretKey generateKey(String algorithm, int keySize, byte[] seed) throws NoSuchAlgorithmException {
        KeyGenerator kg = KeyGenerator.getInstance(algorithm);
        if (seed != null) {
            SecureRandom random = new SecureRandom(seed);
            kg.init(keySize, random);
        } else {
            kg.init(keySize);
        }
        return kg.generateKey();
    }

    // 加密
    public static byte[] encrypt(byte[] data, SecretKey key, String algorithm) throws Exception {
        Cipher cipher = Cipher.getInstance(String.format(TRANSFORMATION, algorithm));
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data);
    }

    // 解密
    public static byte[] decrypt(byte[] encryptedData, SecretKey key, String algorithm) throws Exception {
        Cipher cipher = Cipher.getInstance(String.format(TRANSFORMATION, algorithm));
        cipher.init(Cipher.DECRYPT_MODE, key);
        return cipher.doFinal(encryptedData);
    }

    // 字节数组转SecretKey（用于解密时还原密钥）
    public static SecretKey bytesToKey(byte[] keyBytes, String algorithm) {
        return new SecretKeySpec(keyBytes, algorithm);
    }
}