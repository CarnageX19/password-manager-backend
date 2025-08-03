const jwt = require('jsonwebtoken')
require('dotenv').config();

class jwtServices{
    constructor()
    {
        this.jwtDuration = process.env.JWT_EXPIRES_IN;
        this.jwtKey = process.env.JWT_KEY;
        this.jwtRefreshKey = process.env.JWT_REFRESH_KEY;
        this.jwtRefreshDuration = process.env.JWT_REFRESH_EXPIRES_IN;
    }

    generateToken(username)
    {
        return jwt.sign({username:username},this.jwtKey, {expiresIn:this.jwtDuration});
    }

    generateRefreshToken(username){
        return jwt.sign({username:username},this.jwtRefreshKey, {expiresIn:this.jwtRefreshDuration});
    }

    verifyToken(token)
    {
        try{
            return jwt.verify(token, this.jwtKey)
        }catch{
            return null
        }
    }

    verifyRefreshToken(token)
    {
        try{
            return jwt.verify(token,this.jwtRefreshKey)
        }catch{
            return null
        }
    }

    //for express middleware
    verifyTokenMiddleware = (req,res,next)=>{
        const authHeader = req.headers['authorization'];
        const token = authHeader.split(' ')[1];

        if (!token) 
            return res.status(401).json({ error: 'No token provided' });

        const decoded = this.verifyToken(token);
        if(!decoded)
            return res.status(403).json({ error: 'Invalid or expired token' });

        console.log(`Decoded username ${decoded.username}`)
        req.username = decoded.username;
        next()
    }
}

const jwtService = new jwtServices();
module.exports = jwtService;