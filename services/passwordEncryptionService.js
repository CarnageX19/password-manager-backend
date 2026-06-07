const bcrypt = require('bcrypt');
const crypto = require('crypto');

class Encryption {
  constructor() {
    this.saltingRounds = 10;
  }

  async encrypt(plainPassword) {
    try {
      const hashedPassword = await bcrypt.hash(plainPassword, this.saltingRounds);
      return hashedPassword;
    } catch (err) {
      console.error('Error hashing password:', err);
    }
  }

  async compare(enteredPassword, storedHashedPassword) {
    try {
      const isMatch = await bcrypt.compare(enteredPassword, storedHashedPassword);
      return isMatch;
    } catch (err) {
      console.error('Error comparing password:', err);
    }
  }

  getSalt()
  {
    return crypto.randomBytes(16).toString('base64');
  }

  encryptPasswordSymmetric(plaintextPassword, masterPassword, salt) {//masterPassword and salt is used to generate the key
    const key = crypto.pbkdf2Sync(masterPassword, salt, 100000, 32, 'sha256');//generate key
    const iv = crypto.randomBytes(16);

    const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
    let encrypted = cipher.update(plaintextPassword, 'utf8', 'base64');
    encrypted += cipher.final('base64');

    return {
      encryptedPassword: encrypted,
      iv: iv.toString('base64'),
    };
  }

  decryptPasswordSymmetric(encryptedPassword, masterPassword, salt, ivBase64) {
    const key = crypto.pbkdf2Sync(masterPassword, salt, 100000, 32, 'sha256');//same key is generated

    const iv = Buffer.from(ivBase64, 'base64');//same iv generated

    const decipher = crypto.createDecipheriv('aes-256-cbc', key, iv);
    let decrypted = decipher.update(encryptedPassword, 'base64', 'utf8');
    decrypted += decipher.final('utf8');

    return decrypted;
}

  getRecoveryKey()
  {
    const bytes=16;  
    return crypto.randomBytes(bytes)
        .toString('hex')
        .match(/.{1,4}/g)
        .join('-')
        .toUpperCase();
  }

}
const enc = new Encryption()
module.exports = enc;