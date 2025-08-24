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
    origin:frontEndUrl,
    credentials:true, //allows cookies to be sent
}));
app.use(express.json());
app.use(cookieParser());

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

//this route will be required to refresh the access token which expires everynow and then
app.post('/refresh',(req,res)=>{
    const refreshToken = req.cookies.refreshToken;
    const decoded = jwtService.verifyRefreshToken(refreshToken);
    if(decoded)
    {
        console.log(`Generating token for ${decoded.username}`)
        const token = jwtService.generateToken(decoded.username)
        res.json({token:token,username:decoded.username})
    }
    else
        res.status(403).json({message:'Login expired, please login again'})
})

app.post('/protected',jwtService.verifyTokenMiddleware,async(req,res)=>{
    await sql.fetchCredentials(req.username)
    res.json({username: `${req.username}`});
})

app.post('/addCredentials',async (req,res)=>{
    const {username,url,web_username,password,master_pass} = req.body;
    const responseCode = await sql.addWebsiteCredentials(username,url,web_username,password,master_pass)
    res.json({responseCode:responseCode})
})

app.post('/fetchCredentials',async(req,res)=>{
    const username = req.body.username;
    const creds = await sql.fetchCredentials(username);
    res.json({creds:creds});
})

app.post('/checkMasterPassword',async(req,res)=>{
    const username = req.body.username;
    const responseCode= await sql.checkMasterPassword(username);

    res.json({responseCode:responseCode})
})

app.post('/setMasterPin',async(req,res)=>{
    const {username,pin} = req.body;
    const responseCode = await sql.setMasterPin(username,pin);

    res.json({responseCode:responseCode})
})

app.post('/getPassword',async(req,res)=>{
    const {username, id, master_pass} = req.body;
    const password = await sql.getPassword(username,id,master_pass);
    res.json({password:password});
});

app.post('/updateCredentials',async(req,res)=>{
    const {username,id,web_username,pass,master_pass} = req.body;
    const response = await sql.updateCredentials(username,id,web_username,master_pass);

    res.json({responseCode:response})
})

app.post('/deleteCredentials',async(req,res)=>{
    const {username,id,url,master_pass} = req.body;
    const response = await sql.deleteWebCreds(username,id,url,master_pass);
    res.json({responseCode:response});
})

app.post('/updatePassword',async(req,res)=>{
    const {username,id,url,web_username,password,master_pass} = req.body;
    const response = await sql.updatePassword(username,id,url,web_username,password,master_pass);
    res.json({responseCode:response})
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