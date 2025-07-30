const jwt = require('jsonwebtoken')
require('dotenv').config();

class jwtServices{
    constructor()
    {
        this.jwtDuration = process.env.JWT_EXPIRES_IN;
        this.jwtKey = process.env.JWT_KEY;
    }

    generateToken(username)
    {
        return jwt.sign({username:username},this.jwtKey, {expiresIn:this.jwtDuration});
    }

    verifyToken(token)
    {
        try{
            return jwt.verify(token, this.jwtKey)
        }catch{
            return null
        }
    }

    verifyTokenMiddleware = (req,res,next)=>{
        const authHeader = req.headers['authorization'];
        const token = authHeader.split(' ')[1];

        if (!token) 
            return res.status(401).json({ error: 'No token provided' });

        const decoded = this.verifyToken(token);
        if(!decoded)
            return res.status(403).json({ error: 'Invalid or expired token' });

        req.username = decoded;
        next()
    }
}

module.exports = jwtServices;