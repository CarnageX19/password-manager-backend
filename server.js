require('dotenv').config();
const express = require('express');
const app = new express();
const sql = require('./services/sqlServices');
const cors = require('cors');
const jwtService = require('./services/jwtServices');
const cookieParser = require('cookie-parser');
const frontEndUrl = process.env.FRONTEND_URL.split(",");;
const ms = require('ms')//converts string interpretation to miliseconds, eg. 7d to milliseconds i.e. 604800000ms
//For local SSL Certificates
const fs = require('fs');
const https = require('https');
const path = require("path");
const log = require('./services/logger.js')

const PORT = Number(process.env.PORT || 8000);
const HOST = process.env.HOST || "0.0.0.0";
const frontendDist = path.join(__dirname, "../frontend/dist");// directory of compiled build of react frontend
//middlewares
app.use(cors({
  origin: frontEndUrl, 
  credentials: true
}));

app.use(express.json());
app.use(cookieParser());

app.use(express.static(frontendDist));

const {verifyTokenMiddleware,generateNewTokenMiddleware} = require('./middlewares/jwtTokenMiddlewares.js');
const checkMasterKeyStateMiddleware = require('./middlewares/checkMasterKeyStateMiddleware.js');

//this route will be required to refresh the access token which expires everynow and then(expire duration can be set in .env)
app.post('/refresh',generateNewTokenMiddleware,(req,res)=>{
    const token = req.token;
    log(`Token Refresh inititated by ${req.username}`)
    res.json({token:token, username:req.username});
})

app.post('/signup',async (req,res)=>{
    const {username,password} = req.body;
    const {recoveryKey,responseCode,message} = await sql.signup(username.toLowerCase(),password);
    res.json({recoveryKey : recoveryKey,responseCode:responseCode,message:message});
})

//this route is unused, needs to be modified to allow user account deletion
app.post('/deleteUser',async (req,res)=>{
    const {password} = req.body;
    const username = req.username;
    const responseCode = await sql.deleteUser(username,password);
    res.json({response:responseCode});
})

app.post('/login',async (req,res)=>{
    const {username,password} = req.body;
    const responseCode = await sql.login(username,password);

    if(responseCode == 1)
    {
        const token = jwtService.generateToken(username);//short duration token
        const refreshToken = jwtService.generateRefreshToken(username);//long duration token

        res.cookie('refreshToken',refreshToken,{
            httpOnly:true,
            secure:true,//will change later upon deploying
            sameSite:"None",
            maxAge:ms(process.env.JWT_REFRESH_EXPIRES_IN)-1//cookie age same as jwtRefreshToken duration
        })

        res.json({response:responseCode,token:token});
    }
    else
        res.json({response:responseCode,token:null});
})

//returns username
app.post('/protected',verifyTokenMiddleware,async(req,res)=>{
    log(`Token verification inititated by ${req.username}`);//temporary console logging
    res.json({username: `${req.username}`});
})

app.post('/addCredentials',verifyTokenMiddleware,checkMasterKeyStateMiddleware,async (req,res)=>{
    const {url,web_username,password,master_pass} = req.body;
    const username = req.username;
    const {responseCode,masterKey,message} = await sql.addWebsiteCredentials(username,url,web_username,password,master_pass,req.masterKey,req.verified)
    res.json({responseCode:responseCode,masterKey:masterKey,message:message})
})

app.post('/fetchCredentials',verifyTokenMiddleware,async(req,res)=>{
    const username = req.username;
    const creds = await sql.fetchCredentials(username);
    res.json({creds:creds});
})

//this is different than /fetchCredentials, it only fetches credential on one website
app.post('/getCredentials',verifyTokenMiddleware,checkMasterKeyStateMiddleware,async(req,res)=>{
    const username = req.username;
    const {website,masterKey} = req.body;

    //usually when this route is called, masterKey will always be set,
    //this serve as extra caution
    const verified = req.verified;
    if(!verified)
        return res.status(401).json({error:"Unauthorized Access"})
    
    const {responseCode,credentials,message} = await sql.getCredentials(username,website,masterKey);
    res.json({credentials:credentials,responseCode:responseCode,message:message})
})

//verifies if the entered masterpin is correct then sends masterKey if yes
app.post('/getMasterKey',verifyTokenMiddleware,async(req,res)=>{
    const username = req.username;
    const {masterPin} = req.body
    const result =  await sql.verifyMasterPin(username,masterPin);
    if(result === 1)
    {
        const masterKey = await sql.getMasterKey(username,masterPin)
        log(`server.js getMasterKey route: masterPin OK`)
        log(`server.js getMasterKey route: sending masterKey`)
        res.json({responseCode:1,masterKey:masterKey,message:'Success'})
    }
    else
        res.json({responseCode:-1,masterKey:null,message:'Incorrect Master PIN'})
})

//checks the existence of master pin
app.post('/checkMasterPassword',verifyTokenMiddleware,async(req,res)=>{
    const username = req.username;
    const responseCode= await sql.checkMasterPassword(username);

    res.json({responseCode:responseCode})
})

app.post('/setMasterPin',verifyTokenMiddleware,async(req,res)=>{
    const username = req.username;
    const {pin} = req.body;
    const responseCode = await sql.setMasterPin(username,pin);

    res.json({responseCode:responseCode})
})

app.post('/getPassword',verifyTokenMiddleware,checkMasterKeyStateMiddleware,async(req,res)=>{
    const {id, masterPin} = req.body;
    const username = req.username;
    const verified = req.verified;
    const {responseCode,password,masterKey,message} = await sql.getPassword(username,id,req.masterKey,masterPin,verified);
    res.json({responseCode:responseCode,password:password,masterKey:masterKey,message:message});
});

app.post('/updateCredentials',verifyTokenMiddleware,checkMasterKeyStateMiddleware,async(req,res)=>{
    const {id,web_username,master_pass} = req.body;
    const username = req.username;
    const {masterKey,responseCode,message} = await sql.updateCredentials(username,id,web_username,master_pass,req.masterKey,req.verified);
    res.json({responseCode:responseCode,masterKey:masterKey,message:message})
})

app.post('/updateCredentialsBE',verifyTokenMiddleware,checkMasterKeyStateMiddleware,async(req,res)=>{
    const username = req.username;
    const masterKey = req.masterKey;
    
    if(!req.verified)//despite the request being from extension, incase the masterKey is not provided --> could indicate tampering
    {
        res.status(401).json({
            responseCode:'0',
            message:'MasterKey not set'
        })
        return;
    }

    //this one updates both username and password
    const {id,web_username,password} = req.body;
    const {responseCode,message} = await sql.updateCredentialsBE(username,id,web_username,password,masterKey);
    res.json({responseCode:responseCode,message:message});
})

app.post('/deleteCredentials',verifyTokenMiddleware,checkMasterKeyStateMiddleware,async(req,res)=>{
    const {id,url,master_pass} = req.body;
    const username = req.username;
    const {masterKey,responseCode,message} = await sql.deleteWebCreds(username,id,url,master_pass,req.masterKey,req.verified);
    res.json({responseCode:responseCode,masterKey:masterKey,message:message})
})

app.post('/updatePassword',verifyTokenMiddleware,checkMasterKeyStateMiddleware,async(req,res)=>{
    const {id,url,web_username,password,master_pass} = req.body;
    const username = req.username;
    const {masterKey,responseCode,message} = await sql.updatePassword(username,id,url,web_username,password,master_pass,req.masterKey,req.verified);

    res.json({responseCode:responseCode,masterKey:masterKey,message:message})
})

app.post('/recovery',async(req,res)=>{
    const {username, recoveryKey} = req.body;
    const response = await sql.recovery(username, recoveryKey);
    res.json({response});
})

app.post('/changePassword',async(req,res)=>{
    const {username, password} = req.body;
    const response = await sql.changePassword(username, password);
    res.json({response});
})

app.post('/logout', (req, res) => {
    res.clearCookie('refreshToken', {
        httpOnly: true,
        secure: true,
        sameSite: 'None', 
    });
    res.status(200).json({ message: 'Logged out successfully' });
})

app.get('/test',(req,res)=>{    
    res.send(`<p>Server is up</p>`);
})

app.get('/hello',(req,res)=>{
    console.log('Hello Route called')
    res.send(`Backend Says hello`)
})

//navigation is handled by react router, if browser tries to open a route directly
//it will be served index.html instead
app.use((req, res, next) => {
    if (req.method !== "GET" ||!req.headers.accept?.includes("text/html")) 
        return next();

    res.sendFile(path.join(frontendDist, "index.html"));
});

https.createServer({
    key: fs.readFileSync(path.join(__dirname, "keys", "localhost+2-key.pem")),
    cert: fs.readFileSync(path.join(__dirname, "keys", "localhost+2.pem"))
}, app).listen(PORT, HOST, () => {
    console.log("HTTPS server listening on port 8000");
});