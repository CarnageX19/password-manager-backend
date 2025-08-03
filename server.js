const express = require('express');
const app = new express();
const sql = require('./services/sqlServices');
const cors = require('cors');
const jwtService = require('./services/jwtServices');
const cookieParser = require('cookie-parser');
const frontEndUrl = process.env.FRONTEND_URL;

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
    res.json({response:responseCode,token:token,refreshToken:refreshToken});
})

//this route will be required to refresh the access token which expires everynow and then
app.post('/refresh',(req,res)=>{
    const refreshToken = req.body.refreshToken;
    console.log(`refresh token recieved: ${refreshToken}`)
    const decoded = jwtService.verifyRefreshToken(refreshToken);
    console.log(`Decoded refresh token: ${JSON.stringify(decoded)}`)
    if(decoded)
    {
        console.log(`Generating token for ${decoded.username}`)
        const token = jwtService.generateToken(decoded.username)
        res.json({token:token})
    }
    else
        res.status(403).json({message:'Login expired, please login again'})
})

app.post('/protected',jwtService.verifyTokenMiddleware,(req,res)=>{
    res.json({message: `Welcome! ${req.username}`})
})

app.listen(8000,()=>{
    console.log(`Server listening to 8000`)
})