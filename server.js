const express = require('express');
const app = new express();
const sql = require('./services/sqlServices');
const cors = require('cors');
const jwtService = require('./services/jwtServices');
const cookieParser = require('cookie-parser');
const frontEndUrl = process.env.FRONTEND_URL;
const ms = require('ms')//converts string interpretation to miliseconds, eg. 7d to milliseconds i.e. 604800000ms

//For temporary local SSL Certificates
const fs = require('fs');
const https = require('https');


app.use(cors({
  origin: [/^chrome-extension:\/\//, frontEndUrl], 
  credentials: true
}));

app.use(express.json());
app.use(cookieParser());

//this route will be required to refresh the access token which expires everynow and then(expire duration can be set in .env)
app.post('/refresh',jwtService.generateNewTokenMiddleware,(req,res)=>{
    const token = req.token;
    res.json({token:token})
})

app.post('/signup',async (req,res)=>{
    const {username,password} = req.body;
    const {recoveryKey,responseCode,message} = await sql.signup(username.toLowerCase(),password);
    res.json({recoveryKey : recoveryKey,responseCode:responseCode,message:message});
})

app.post('/deletecreds',jwtService.generateNewTokenMiddleware,async (req,res)=>{
    const {password} = req.body;
    const username = req.username;
    const responseCode = await sql.deleteCreds(username,password);
    res.json({response:responseCode});
})

app.post('/login',async (req,res)=>{
    const {username,password} = req.body;
    const responseCode = await sql.login(username,password);
    const token = jwtService.generateToken(username);//short duration token
    const refreshToken = jwtService.generateRefreshToken(username);//long duration token

    res.cookie('refreshToken',refreshToken,{
        httpOnly:true,
        secure:true,//will change later upon deploying
        sameSite:"None",
        maxAge:ms(process.env.JWT_REFRESH_EXPIRES_IN)-1//cookie age same as jwtRefreshToken duration
    })

    res.json({response:responseCode,token:token});
})

//returns username
app.post('/protected',jwtService.verifyTokenMiddleware,async(req,res)=>{
    console.log(`Token verification inititated by ${req.username}`);//temporary console logging
    res.json({username: `${req.username}`});
})

app.post('/addCredentials',jwtService.verifyTokenMiddleware,async (req,res)=>{
    const {url,web_username,password,master_pass} = req.body;
    const username = req.username;
    const responseCode = await sql.addWebsiteCredentials(username,url,web_username,password,master_pass)
    res.json({responseCode:responseCode})
})

app.post('/fetchCredentials',jwtService.verifyTokenMiddleware,async(req,res)=>{
    const username = req.username;
    const creds = await sql.fetchCredentials(username);
    res.json({creds:creds});
})

app.post('/checkMasterPassword',jwtService.verifyTokenMiddleware,async(req,res)=>{
    const username = req.username;
    const responseCode= await sql.checkMasterPassword(username);

    res.json({responseCode:responseCode})
})

app.post('/setMasterPin',jwtService.verifyTokenMiddleware,async(req,res)=>{
    const username = req.username;
    const {pin} = req.body;
    const responseCode = await sql.setMasterPin(username,pin);

    res.json({responseCode:responseCode})
})

app.post('/getPassword',jwtService.verifyTokenMiddleware,async(req,res)=>{
    const {id, master_pass} = req.body;
    const username = req.username;
    const password = await sql.getPassword(username,id,master_pass);
    res.json({password:password});
});

app.post('/updateCredentials',jwtService.verifyTokenMiddleware,async(req,res)=>{
    const {id,web_username,pass,master_pass} = req.body;
    const username = req.username;
    const response = await sql.updateCredentials(username,id,web_username,master_pass);

    res.json({responseCode:response})
})

app.post('/deleteCredentials',jwtService.verifyTokenMiddleware,async(req,res)=>{
    const {id,url,master_pass} = req.body;
    const username = req.username;
    const response = await sql.deleteWebCreds(username,id,url,master_pass);
    res.json({responseCode:response});
})

app.post('/updatePassword',jwtService.verifyTokenMiddleware,async(req,res)=>{
    const {id,url,web_username,password,master_pass} = req.body;
    const username = req.username;
    const response = await sql.updatePassword(username,id,url,web_username,password,master_pass);
    res.json({responseCode:response})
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

https.createServer({
  key: fs.readFileSync('./localhost-key.pem'),
  cert: fs.readFileSync('./localhost.pem')
}, app).listen(8000, () => {
  console.log('HTTPS Server running on https://localhost:8000/test');
});