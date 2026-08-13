const bcrypt = require('bcrypt');
const crypto = require('crypto');

class Encryption {
  constructor() {
    this.saltingRounds = 10;
    this.PBKDF2_ITERATIONS = 100000;
  }

  async encrypt(plainPassword) {//one way hash function
    try {
      const hashedPassword = await bcrypt.hash(plainPassword, this.saltingRounds);
      return hashedPassword;
    } catch (err) {
      console.error('Error hashing password:', err);
    }
  }

  async compare(enteredPassword, storedHashedPassword) {//plan hash comparator for one way hash function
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

  getRandom256bitStream()
  {
    return crypto.randomBytes(32);
  }

  getRandom128bitStream()
  {
    return crypto.randomBytes(16);
  }

  //masterKey, salt and iv are JS Buffers.
  //masterPin is the plaintext string entered by the user.
  encryptMasterKey(masterKey,masterPin,salt,iv)
  {
    //key encryption key -> encryption key to encrypt master key
    const kek = crypto.pbkdf2Sync(masterPin,salt,this.PBKDF2_ITERATIONS,32,"sha256");
    const cipher = crypto.createCipheriv("aes-256-cbc",kek,iv);

    //use the kek generated from pin to encrypt master key
    const encryptedMasterKey = Buffer.concat([cipher.update(masterKey),cipher.final()])
    
    //encryptedMasterkey is returned as a buffer not as a string
    return encryptedMasterKey
  } 

  generateEncryptedMasterKey(masterPin)
  {
    const masterKey = this.getRandom256bitStream();
    const salt = this.getRandom128bitStream();
    const iv = this.getRandom128bitStream();//some random initial vector

    const encryptedMasterKey = this.encryptMasterKey(masterKey,masterPin,salt,iv);

    //Return Base64 strings because the caller (sqlServices)
    //stores/transmits the values as strings.
    return {encryptedMasterKey:encryptedMasterKey.toString("base64"), salt:salt.toString("base64"), iv:iv.toString("base64")};
  }

  decryptMasterKey(encryptedMasterKey, masterPin, salt, iv)
  {
      //Convert Base64 strings back to Buffers, since this function is called by sqlServices
      const encryptedMasterKeyBuffer = Buffer.from(encryptedMasterKey, "base64");
      const saltBuffer = Buffer.from(salt, "base64");
      const ivBuffer = Buffer.from(iv, "base64");

      //Regenerate the Key Encryption Key (KEK)
      const kek = crypto.pbkdf2Sync(masterPin, saltBuffer, 100000, 32, "sha256");

      //Decrypt the Master Key
      const decipher = crypto.createDecipheriv("aes-256-cbc", kek, ivBuffer);

      const masterKey = Buffer.concat([decipher.update(encryptedMasterKeyBuffer),decipher.final()]);

      //decrypted masterKey is returned as a buffer not as a string
      return masterKey;
  }

  changePin(encryptedMasterKey,oldMasterPin,newMasterPin,salt,iv)
  {
      const masterKey = this.decryptMasterKey(encryptedMasterKey,oldMasterPin,salt,iv);

      const newSalt = this.getRandom128bitStream();
      const newIV = this.getRandom128bitStream();

      const newEncryptedMasterKey = this.encryptMasterKey(masterKey,newMasterPin,newSalt,newIV);

      //encrypted new master key is a buffer not a string
      return newEncryptedMasterKey
  }

  encryptPasswordSymmetric(plaintextPassword, masterKey) {
    //masterKey is recived as string not a buffer since this function is called by sqlServices
    //masterKey is used encrypt the password
    const masterKeyBuffer = Buffer.from(masterKey, "base64");
    const iv = this.getRandom128bitStream();
    const cipher = crypto.createCipheriv("aes-256-cbc",masterKeyBuffer,iv);

    const encrypted = Buffer.concat([cipher.update(Buffer.from(plaintextPassword, "utf8")),cipher.final()]);

    //Return Base64 strings because the caller (sqlServices)
    //stores/transmits the values as strings.
    return {
      encryptedPassword: encrypted.toString('base64'),
      iv: iv.toString('base64'),
    };
  }

  decryptPasswordSymmetric(encryptedPassword, masterKey,iv) {

    const encryptedPasswordBuffer = Buffer.from(encryptedPassword, "base64");
    const ivBuffer = Buffer.from(iv, "base64");
    const masterKeyBuffer = Buffer.from(masterKey,"base64")

    const decipher = crypto.createDecipheriv("aes-256-cbc",masterKeyBuffer,ivBuffer);

    const decryptedPassword = Buffer.concat([decipher.update(encryptedPasswordBuffer),decipher.final()]);

    //Return Base64 strings because the caller (sqlServices)
    //stores/transmits the values as strings.
    return decryptedPassword.toString("utf8");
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