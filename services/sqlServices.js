require('dotenv').config();
const encryptionService = require('./passwordEncryptionService');
const {Client} = require('pg');
const { v4: uuidv4 } = require('uuid');

class sqlServices{

    constructor()
    {
        this.db_name = process.env.POSTGRES_DB_NAME;
        this.db_port = process.env.POSTGRES_DB_PORT;
        this.db_hostname = process.env.POSTGRES_HOSTNAME;
        this.db_password = process.env.POSTGRES_PASSWORD;
        this.db_user = process.env.POSTGRES_DB_USER || 'postgres';

        this.db_url = `postgresql://${this.db_user}:${this.db_password}@${this.db_hostname}:${this.db_port}/${this.db_name}`;

        this.connection = new Client({
            connectionString: this.db_url,
            ssl: {
                rejectUnauthorized: false
            }
        })

        this.usertable = 'creds';
        this.password_table = 'mass_table';
        this.master_password_table='master';

        this.connection.connect().then(()=>{
            console.log('Database connection established')
        }).catch((err)=>{
            console.log(`Failed to connect to database: ${err}`)
        })
    }
    async checkUser(username)
    {
        const query = `SELECT * FROM ${this.usertable} WHERE username = ($1)`;
        const value=[username]
        try {
            const res = await this.connection.query(query, value)
            const exists =  res.rowCount!==0;
            if(exists)
            {
                const hashedPassword = res.rows[0].password;
                return {exists, hashedPassword}
            }
            return {exists};
        } catch (error) {
            console.error(`sqlServices Error: Unable to check user ${username}: ${error}`)
        }
    }

    async signup(username,password)
    {
        const {exists} = await this.checkUser(username);
        if(exists)
            return {recoveryKey:null, responseCode:2, message:'User Already Exists'}
        
        const hashedPassword = await encryptionService.encrypt(password);
        const salt = encryptionService.getSalt()
        const recoveryKey = encryptionService.getRecoveryKey()

        const insertQuery = `INSERT INTO ${this.usertable} VALUES ($1,$2,$3,$4)`;
        const values = [username, hashedPassword, salt, recoveryKey];
        
        try {
            await this.connection.query(insertQuery,values);
            return {recoveryKey,responseCode:1,message:'Signup Complete'};
        } catch (error) {
            console.log(`Signup: Insertion query failed: ${error}`)
            return {recoveryKey:null, responseCode:0, message:'Database ran into errors'}
        }
    }

    async login(username, password)//0 for incorrect username, -1 for incorrect password, 1 for success, 2 server ran into error
    {
        try{
            const {exists, hashedPassword} = await this.checkUser(username);
            if(!exists)
                return 0//user not found
            else
            {
                if(!await encryptionService.compare(password,hashedPassword))
                    return -1;//incorrect password
                else
                    return 1;
            }
            
        }catch(err)
        {
            console.log(`login: unable to query usertable: ${err}`)
            return 2;
        }
    }

    async recovery(username, recoveryKey)
    {
        const selectQuery = `SELECT * FROM ${this.usertable} WHERE username=($1)`;
        const values = [username];
        try {
            const resp = await this.connection.query(selectQuery, values);
            if(resp.rowCount === 0)
                return 0;
            else
            {
                const storedRecoveryKey = resp.rows[0].recovery_key;
                if(recoveryKey == storedRecoveryKey)
                    return 1
                return 2;
            }
        } catch (error) {
            console.error(`sqlServices recovery: ERROR: ${error}`);
            return 3
        }
    }

    async changePassword(username, password)
    {
        const hashedPassword = await encryptionService.encrypt(password);
        const updateQuery = `UPDATE ${this.usertable} SET password = ($1) WHERE username = ($2)`;
        const values = [hashedPassword, username];

        try {
            await this.connection.query(updateQuery, values);
            return 1;
        } catch (error) {
            console.error(`sqlServices changePassword: Password Change Failed: ${error}`)
            return 0;
        }
    }

    async deleteCreds(username,password)//0 for incorrect username, -1 for incorrect password, 1 for success, 2 server ran into error
    {
        const selectQuery = `SELECT * FROM ${this.usertable} WHERE username = ($1)`;
        
        try {
            const result = await this.connection.query(selectQuery,[username]);
            if(result.rows.length === 0)
            {
                console.log(`No user with the name ${username} found`)
                return 0;
            }
            else
            {
                const storedHashedPassword = result.rows[0].password;
                if(!(await encryptionService.compare(password,storedHashedPassword)))
                    return -1;
                else{
                    const deleteQuery = `DELETE FROM ${this.usertable} WHERE username = ($1)`;
                    try {
                        await this.connection.query(deleteQuery,[username]);
                        console.log(`Server attempted to delete username: ${username}`)
                        return 1;
                    } catch (error) {
                        console.log(`deleteCreds: Delete query failed: error`);
                        return 2;
                    }
                }
                    
            }
        } catch (error) {
            console.log(`deleteCreds: Failed to fetch username: ${error}`)
            return;
        }
    }

    async checkDuplicateCreds(username, url, web_username)
    {
        const duplicateCheckQuery = `SELECT * FROM ${this.password_table} WHERE 
        username = ($1) AND url = ($2) AND web_username = ($3)`;
        const duplicateCheckValues = [username,url,web_username];

        try {
            const resp = await this.connection.query(duplicateCheckQuery,duplicateCheckValues);
            if(resp.rowCount != 0)
            {
                console.log(`Duplicate entry `)
                return [url,web_username];
            }
        } catch (error) {
            console.log(`checkDuplicateCreds: Unable to check for duplicate web creds for username ${username}, ERROR: ${error}`);
        }

        return null;
    }

    async getSalt(username)
    {
        let salt;
        const saltQuery = `SELECT salt FROM ${this.usertable} WHERE username = ($1)`;
        const saltvalues = [username];
        try {
            const response = await this.connection.query(saltQuery,saltvalues);
            salt = response.rows[0].salt;
            return salt;
        } catch (error) {
            console.log(`addWebsiteCredentials: Unable to fetch salt, username = ${username}, ERROR: ${error}`);
            return;
        }
    }

    async addWebsiteCredentials(username, url, web_username, pass,master_pass)
    {
        if(!(await this.verifyMasterPin(username,master_pass)))
            return -1;

        if(url.length == 0 && web_username.length == 0)
            return 2;

        //prevent exact same entry to be entered again
        if(await this.checkDuplicateCreds(username,url,web_username))
            return 3;

        const salt = await this.getSalt(username);
        
        //the encryption key is generated using master_pass and salt, the iv is random
        const {encryptedPassword, iv} = encryptionService.encryptPasswordSymmetric(pass,master_pass,salt);

        const unique_id = uuidv4();
        const insertQuery = `INSERT INTO ${this.password_table} VALUES ($1,$2,$3,$4,$5,$6)`;
        const values = [unique_id, username, url, web_username, encryptedPassword, iv];

        try {
            await this.connection.query(insertQuery,values);
            return 1;
        } catch (error) {
            console.log(`sqlServices addWebsiteCredentials: Unable to add username password for website ${url}, ERROR: ${error}`);
            return 0;
        }
    }

    async checkMasterPassword(username)//checks if master password exists
    {
        const selectQuery = `SELECT * FROM ${this.master_password_table} WHERE username = ($1)`;
        const val = [username];

        try {
            const res = await this.connection.query(selectQuery,val);
            if(res.rowCount == 0)
                return 0
            else
                return 1;
        } catch (error) {
            console.log(`checkMasterPassword: unable to check existence of master password for username: ${username}, ERROR: ${error}`)
            return 2;
        }
    }

    async setMasterPin(username,pin)
    {
        const insertQuery = `INSERT INTO ${this.master_password_table}(username,master) VALUES ($1,$2)`;
        const hashedPin = await encryptionService.encrypt(pin);
        const values = [username,hashedPin];

        try {
            await this.connection.query(insertQuery,values);
        } catch (error) {
            console.log(`setMasterPin: Unable to set Master pin for username ${username}, ERROR: ${error}`);
            return 0;
        }

        return 1;
    }
    
    async verifyMasterPin(username, pin)
    {
        const selectQuery = `SELECT master from ${this.master_password_table} WHERE username = ($1)`;
        const values = [username];

        try {
            const response = await this.connection.query(selectQuery,values);
            const storedHashedPin = response.rows[0].master;
            if(await encryptionService.compare(pin,storedHashedPin))
                return 1;
            else
                return 0;
        } catch (error) {
            console.log(`verifyMasterPin: Error verifying master pin for user ${username}: ERROR: ${error}`);
        }
    }

    async fetchCredentials(username)
    {
        const selectQuery = `SELECT id,url,web_username FROM ${this.password_table} WHERE username = ($1)`;
        const values = [username];

        try {
            const response = await this.connection.query(selectQuery,values);
            if(response.rowCount == 0)
                return null;
            return response.rows;
        } catch (error) {
            console.log(`fetchCredentials: Unable to fetch credentials for username: ${username}, ERROR: ${error}`);
            return 0;
        }
    }

    async getPassword(username,id,master_pass)
    {
        const selectQuery = `SELECT pass,iv from ${this.password_table} WHERE username=($1) AND id = ($2)`;
        const values = [username,id];

        if(!(await this.verifyMasterPin(username,master_pass)))
            return null;

        let storedHashedPassword, iv;
        try {
            const resp = await this.connection.query(selectQuery,values);
            storedHashedPassword = resp.rows[0].pass; 
            iv = resp.rows[0].iv;
        } catch (error) {
            console.log(`getPassword: Unable to fetch password for username ${username}, ERROR: ${error}`);
            return null;
        }

        const salt = await this.getSalt(username);
        const password = encryptionService.decryptPasswordSymmetric(storedHashedPassword,master_pass,salt,iv);
        return password; 
    }

    async updateCredentials(username,id,web_username,master_pass)
    {
        const salt = await this.getSalt(username);

        if(!(await this.verifyMasterPin(username,master_pass)))
            return -1;

        const updateQuery = `UPDATE ${this.password_table} 
        SET web_username = ($1) 
        WHERE username = ($2) AND id = ($3)`;

        const values = [web_username,  username, id];

        try {
            await this.connection.query(updateQuery,values);
            return 1;
        } catch (error) {
            console.log(`sqlServices updateCredentials: Unable to update username password for website ${url} and username = ${username}, ERROR: ${error}`);
            return 2;
        }
    }

    async deleteWebCreds(username,id,url,master_pass)
    {
        if(!(await this.verifyMasterPin(username,master_pass)))
            return -1;

        const deleteQuery = `DELETE FROM ${this.password_table} WHERE username = ($1) AND id=($2) AND url=($3)`;
        const values = [username,id,url];
        
        try {
            const result = await this.connection.query(deleteQuery, values);
            return result.rowCount > 0 ? 1 : 2; // return 2 if nothing deleted
        } catch (error) {
            console.log(`deleteWebCreds: Unable to delete web creds for user: ${username}, ERROR: ${error}`);
            return 2;
        }
    }

    async updatePassword(username,id,url,web_username,password,master_pass)
    {
        if(!(await this.verifyMasterPin(username,master_pass)))
            return -1;

        //password hash needs to generated again;
        const salt = await this.getSalt(username);
        const {encryptedPassword, iv} = encryptionService.encryptPasswordSymmetric(password,master_pass,salt);

        const updateQuery = `UPDATE ${this.password_table} 
        SET pass = ($1), iv = ($2) 
        WHERE username = ($3) AND id = ($4) AND url = ($5) AND web_username = ($6)`;
        const values = [encryptedPassword,iv,username,id,url,web_username];

        try {
            const resp = await this.connection.query(updateQuery,values);
            return resp.rowCount > 0 ? 1 : 2; // return 2 if nothing deleted
        } catch (error) {
            console.log(`sqlServices updatePassword: Unable to update password for username ${username}, ERROR: ${error}`);
            return 0;
        }
        
    }
}
const sql = new sqlServices()
module.exports = sql;