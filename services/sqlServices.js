require('dotenv').config();
const encryptionService = require('./passwordEncryptionService');
const {Client} = require('pg');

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
        console.log(`sqlServices signup salt: ${salt}`)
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

    
}
const sql = new sqlServices()
module.exports = sql;