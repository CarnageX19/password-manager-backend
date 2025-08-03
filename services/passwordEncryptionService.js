const bcrypt = require('bcrypt');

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
}
const enc = new Encryption()
module.exports = enc;