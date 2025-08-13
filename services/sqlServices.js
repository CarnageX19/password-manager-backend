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

        this.db_url = `postgresql://${this.db_user}:${this.db_password}@db.${this.db_hostname}.supabase.co:${this.db_port}/${this.db_name}`;
        this.connection = new Client({
            connectionString: this.db_url,
            ssl: {
                rejectUnauthorized: false
            }
        })

        console.log(this.db_url)

        this.usertable = 'creds';
        this.password_table = 'mass_table';
        this.master_password_table='master';

        this.connection.connect().then(()=>{
            console.log('Database connection established')
        }).catch((err)=>{
            console.log(`Failed to connect to databse: ${err}`)
        })
    }


    async signup(username,password)
    {
        const hashedPassword = await encryptionService.encrypt(password);
        const salt = encryptionService.getSalt()

        const insertQuery = `INSERT INTO ${this.usertable} VALUES ($1,$2,$3)`;
        const values = [username, hashedPassword, salt];
        
        try {
            await this.connection.query(insertQuery,values);
        } catch (error) {
            console.log(`Signup: Insertion query failed: ${error}`)
        }
    }

    async login(username, password)//0 for incorrect username, -1 for incorrect password, 1 for success, 2 server ran into error
    {
        const selectQuery = `SELECT * FROM ${this.usertable} WHERE username = ($1)`
        try{
            const result = await this.connection.query(selectQuery,[username]);
            if(result.rows.length === 0)
                return 0//user not found
            else
            {
                const storedHashedPassword = result.rows[0].password;
                if(!await encryptionService.compare(password,storedHashedPassword))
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

    async addWebsiteCredentials(username, url, web_username, pass)
    {
        
        console.log('add website credentials called\n')
        const saltQuery = `SELECT salt FROM ${this.usertable} WHERE username = ($1)`;
        const saltvalues = [username];
        try {
            const response = await this.connection.query(saltQuery,saltvalues);
            const salt = response.rows[0].salt;
        } catch (error) {
            console.log(`addWebsiteCredentials: Unable to fetch salt, username = ${username}, ERROR: ${error}`)
        }
        
        const {encryptedPassword, iv} = encryptionService.encryptPasswordSymmetric(pass,master_pass,salt);


        const unique_id = uuidv4();
        const insertQuery = `INSERT INTO ${this.password_table} VALUE ($1,$2,$3,$4,$5,$6)`;
        const values = [unique_id, username, url, web_username, encryptedPassword, iv];

        try {
            this.connection.query(insertQuery,values);
        } catch (error) {
            console.log(`sqlServices addWebsiteCredentials: Unable to add username password for website ${url}, ERROR: ${error}`);
        }
    }

    async checkMasterPassword(username)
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
    
}
const sql = new sqlServices()
module.exports = sql;