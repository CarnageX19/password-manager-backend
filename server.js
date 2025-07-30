const express = require('express')
const app = new express()
const sqlServices = require('./services/sqlServices')
const sql = new sqlServices()
const cors = require('cors');

app.use(cors());
app.use(express.json());

app.post('/signup',async (req,res)=>{
    const {username,password} = req.body;
    await sql.signup(username,password);
    res.json({message:`user creds from frontend recieved for username: ${username}`});
})

app.post('/deletecreds',async (req,res)=>{
    const {username,password} = req.body;
    const responseCode = await sql.deleteCreds(username,password);
    res.json({response:responseCode});
})

app.post('/login',async (req,res)=>{
    const {username,password} = req.body;
    const responseCode = await sql.login(username,password);
    res.json({response:responseCode});
})

app.listen(8000,()=>{
    console.log(`Server listening to 8000`)
})