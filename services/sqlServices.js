const encryptionService = require('./passwordEncryptionService');
const {Client} = require('pg');
const { v4: uuidv4 } = require('uuid');
const log = require('./logger.js')
class sqlServices{

    constructor()
    {
        this.db_name = process.env.POSTGRES_DB_NAME;
        this.db_port = process.env.POSTGRES_DB_PORT;
        this.db_hostname = process.env.POSTGRES_HOSTNAME;
        this.db_password = process.env.POSTGRES_PASSWORD;
        this.db_user = process.env.POSTGRES_DB_USER || 'postgres';

        this.db_url = `postgresql://${this.db_user}:${this.db_password}@${this.db_hostname}:${this.db_port}/${this.db_name}`;

        /*
        this.connection = new Client({
            connectionString: this.db_url,
            ssl: {
                rejectUnauthorized: false
            }
        })
        */

        this.connection = new Client({
            host: this.db_hostname,
            port: Number(this.db_port),
            database: this.db_name,
            user: this.db_user,
            password: this.db_password,
            ssl: false
        });

        this.usertable = 'userlogin_details';//contains login details
        this.password_table = 'credentials_table';//contains stored credentials in the vault 
        this.master_password_table='master_key_table';//contains master pin details

        this.connection.connect().then(()=>{
            log('Database connection established')
        }).catch((err)=>{
            log(`Failed to connect to database: ${err}`)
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
            return {exists,hashedPassword:null};
        } catch (error) {
            console.error(`sqlServices Error: Unable to check user ${username}: ${error}`)
            return {exists:false,hashedPassword:null};
        }
    }

    normalizeUrl(url)
    {
        try {
            const parsed = new URL(
                /^https?:\/\//i.test(url)
                    ? url
                    : `https://${url}`
            );

            return parsed.origin.toLowerCase();
        } catch {
            //if url is null, it will enter catch and return null
            return null;
        }
    }

    async signup(username,password)
    {
        const {exists} = await this.checkUser(username);
        if(exists)
            return {recoveryKey:null, responseCode:2, message:'User Already Exists'}
        
        const hashedPassword = await encryptionService.encrypt(password);
        const recoveryKey = encryptionService.getRecoveryKey()

        const insertQuery = `INSERT INTO ${this.usertable} VALUES ($1,$2,$3)`;
        const values = [username, hashedPassword, recoveryKey];
        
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

    async deleteUser(username,password)//0 for incorrect username, -1 for incorrect password, 1 for success, 2 server ran into error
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

    async getSaltIvEncryptedMasterKey(username)
    {
        let salt,iv,master_key;
        const saltQuery = `SELECT salt,master_key,master_key_iv FROM ${this.master_password_table} WHERE username = ($1)`;
        const saltvalues = [username];
        try {
            const response = await this.connection.query(saltQuery,saltvalues);
            const salt = response.rows[0].salt;
            const master_key = response.rows[0].master_key;
            const iv = response.rows[0].master_key_iv
            return {salt,master_key,iv};
        } catch (error) {
            console.log(`addWebsiteCredentials: Unable to fetch salt, username = ${username}, ERROR: ${error}`);
            return {salt:null,master_key:null,iv:null};
        }
    }

    async getMasterKey(username,master_pin)
    {
        try {
            const {salt,master_key,iv} = await this.getSaltIvEncryptedMasterKey(username);
            const masterKey = encryptionService.decryptMasterKey(master_key,master_pin,salt,iv);
            return masterKey.toString('base64');
        } catch (error) {
            console.error(`sqlServices getMasterKey: ERROR fetching masterkey: ${error}`);
            return null;
        }
    }

    async addWebsiteCredentials(username, url, web_username, pass,master_pin,key,verified=false)
    {
        if(!verified)
            if(!(await this.verifyMasterPin(username,master_pin)))
                return {responseCode:-1,masterKey:null,message:'Incorrect Master PIN'};;

        if(url.length == 0 && web_username.length == 0)
            return {responseCode:2,masterKey:null,message:'Url Length and Web Username is both blank'};;

        if (!url.startsWith("http://") && !url.startsWith("https://"))
            return {responseCode:3,masterKey:null,message:'Url should start with https:// or http://'};;

        //prevent exact same entry to be entered again
        if(await this.checkDuplicateCreds(username,url,web_username))
            return {responseCode:4,masterKey:null,message:'Duplicate Entry'};;

        const masterKey = verified ? key:await this.getMasterKey(username,master_pin);

        if(masterKey==null)
            return 0;
        
        //the encrypted password is generated using a random iv and the masterKey
        const {encryptedPassword, iv} = encryptionService.encryptPasswordSymmetric(pass,masterKey);

        const unique_id = uuidv4();
        const normalizedUrl = this.normalizeUrl(url)

        const insertQuery = `INSERT INTO ${this.password_table} VALUES ($1,$2,$3,$4,$5,$6)`;
        const values = [unique_id, username, normalizedUrl, web_username, encryptedPassword, iv];

        try {
            await this.connection.query(insertQuery,values);
            return {responseCode:1,masterKey,message:'Added!'};
        } catch (error) {
            console.log(`sqlServices addWebsiteCredentials: Unable to add username password for website ${url}, ERROR: ${error}`);
            return {responseCode:0,masterKey,message:'Server Error'};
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
        const hashedPin = await encryptionService.encrypt(pin);
        const {encryptedMasterKey,salt,iv} = encryptionService.generateEncryptedMasterKey(pin)

        const insertQuery = `INSERT INTO ${this.master_password_table}(username,master_key,master_pin,salt,master_key_iv) VALUES ($1,$2,$3,$4,$5)`;
        const values = [username,encryptedMasterKey,hashedPin,salt,iv];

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
        const selectQuery = `SELECT "master_pin" from ${this.master_password_table} WHERE username = ($1)`;
        const values = [username];
        
        try {
            const response = await this.connection.query(selectQuery,values);
            const storedHashedPin = response.rows[0].master_pin;
            if(await encryptionService.compare(pin,storedHashedPin))
                return 1;
            else
                return 0;
        } catch (error) {
            console.log(`verifyMasterPin: Error verifying master pin for user ${username}: ERROR: ${error}`);
            return -1;
        }
    }

    async fetchCredentials(username)//fetches all credentials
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
    //remove the hardcoding
    //fetches credentials for only one website (browser extension route)
    async getCredentials(username,website,master_key)
    {
        const selectQuery = `SELECT id,web_username FROM ${this.password_table} WHERE username = ($1) AND url = ($2)`;
        const normalizedWebsite = this.normalizeUrl(website);
        const values = [username,normalizedWebsite];
 
        try {
            const response = await this.connection.query(selectQuery,values);
            
            const credentials = await Promise.all(
                response.rows.map(async(row,index)=>{
                    const {password,message,responseCode} = await this.getPassword(username,row.id,master_key,'',true);//remove the hardcoding

                    if(responseCode !=1)//something went wrong when fetching password
                        throw new Error(message);

                    return {id:row.id,web_username:row.web_username,password};
                })
            )

            return {credentials:credentials,responseCode:1,message:"Success"}
        } catch (error) {
            console.error(`error: ${error}`);
            return{credentials:null,responseCode:0, message:'Server Ran into errors.'}
        } 
    }

    //if verify is true verify master Pin otherwise dont
    //this will be usefull when 
    async getPassword(username,id,key,master_pin,verified=false)
    {
        const selectQuery = `SELECT pass,iv from ${this.password_table} WHERE username=($1) AND id = ($2)`;
        const values = [username,id];

        if(!verified)
            if(!(await this.verifyMasterPin(username,master_pin)))
                return {responseCode:-1,password:null,masterKey:null,message:"Incorrect PIN!"};

        const masterKey = verified ? key:await this.getMasterKey(username,master_pin);

        let storedHashedPassword, iv;
        try {
            const resp = await this.connection.query(selectQuery,values);
            storedHashedPassword = resp.rows[0].pass; 
            iv = resp.rows[0].iv;
        } catch (error) {
            console.log(`getPassword: Unable to fetch password for username ${username}, ERROR: ${error}`);
            return {responseCode:0,password:null,masterKey:null,message:"Server ran into error!"};
        }

        try {
            
            const password = encryptionService.decryptPasswordSymmetric(storedHashedPassword,masterKey,iv);
            return {responseCode:1,password:password,masterKey:masterKey,message:"Fetched Password Successfully!"}; 
        
        } catch (error) {
            //the decryption can fail if say incorrect masterKey was fetched
            log(`Failed to decrypt password sent by ${username} ERROR: ${error}`)
            return {responseCode:0,password:null,masterKey:null,message:"Password Decryption Failure!"};
        }
    }
    //this only updates web_username
    async updateCredentials(username,id,web_username,master_pin,key,verified=false)
    {
        if(!verified)
            if(!(await this.verifyMasterPin(username,master_pin)))
                return {responseCode:-1,masterKey:null,message:'Incorrect Master PIN'};

        //this will be usefull to keep the masterKey in the persistent storage at the frontend
        const masterKey = verified ? key:await this.getMasterKey(username,master_pin);

        const updateQuery = `UPDATE ${this.password_table} 
        SET web_username = ($1) 
        WHERE username = ($2) AND id = ($3)`;

        const values = [web_username,  username, id];

        try {
            await this.connection.query(updateQuery,values);
            return {responseCode:1,masterKey,message:'Updated Successfully'};
        } catch (error) {
            console.log(`sqlServices updateCredentials: Unable to update username password for website ${url} and username = ${username}, ERROR: ${error}`);
            return {responseCode:2,masterKey:null,message:'Server Ran into error'};
        }
    }
    //updates both username and password
    async updateCredentialsBE(username,id,web_username,password,masterKey)
    {
        const updateQuery = `UPDATE ${this.password_table} 
        SET web_username = ($1), pass = ($2), iv = ($3)
        WHERE id = ($4) AND username = ($5)`;

        const {encryptedPassword, iv} = encryptionService.encryptPasswordSymmetric(password,masterKey);
        const queryValues = [web_username,encryptedPassword, iv, id, username];

        try {
            await this.connection.query(updateQuery,queryValues);
            return {responseCode:1, message:'Successfully Saved'}

        } catch (error) {
            log(`sqlServices updateCredentialsBE Error: ${error}`)
            return {responseCode:0, message:'Server Error'};
        }
    }

    async deleteWebCreds(username,id,url,master_pin,key,verified=false)
    {
        if(!verified)
            if(!(await this.verifyMasterPin(username,master_pin)))
                return {responseCode:-1,masterKey:null,message:"Incorrect PIN"};

        //this will be usefull to keep the masterKey in the persistent storage at the frontend
        const masterKey = verified ? key:await this.getMasterKey(username,master_pin);

        const deleteQuery = `DELETE FROM ${this.password_table} WHERE username = ($1) AND id=($2) AND url=($3)`;
        const values = [username,id,url];
        
        try {
            const result = await this.connection.query(deleteQuery, values);
            if(result.rowCount > 0)
                return {responseCode:1,masterKey,message:'Deleted Successfuly'};
            else
                return {responseCode:2,masterKey,message:'Database Error: Nothing is modified.'};
        } catch (error) {
            console.log(`deleteWebCreds: Unable to delete web creds for user: ${username}, ERROR: ${error}`);
            return {responseCode:2,masterKey:null,message:"Server ran into errors"};
        }
    }

    async updatePassword(username,id,url,web_username,password,master_pin,key,verified=false)
    {
        if(!verified)
            if(!(await this.verifyMasterPin(username,master_pin)))
                return {responseCode:2,masterKey:null,message:"Incorrect PIN"};

        const masterKey = verified ? key:await this.getMasterKey(username,master_pin);
        
        const {encryptedPassword, iv} = encryptionService.encryptPasswordSymmetric(password,masterKey);

        const updateQuery = `UPDATE ${this.password_table} 
        SET pass = ($1), iv = ($2) 
        WHERE username = ($3) AND id = ($4) AND url = ($5) AND web_username = ($6)`;
        const values = [encryptedPassword,iv,username,id,url,web_username];

        try {
            const result = await this.connection.query(updateQuery,values);
            if(result.rowCount > 0)
                return {responseCode:1,masterKey, message:'Updated Successfully!'};
            else
                return {responseCode:2,masterKey,message:'Database Error: Nothing is modified.'};
        } catch (error) {
            console.log(`sqlServices updatePassword: Unable to update password for username ${username}, ERROR: ${error}`);
            return {responseCode:2,masterKey:null,message:"Server Ran into error"};
        }
        
    }
}
const sql = new sqlServices()
module.exports = sql;