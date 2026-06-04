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
            const decoded = jwt.verify(token, this.jwtKey)
            
            return {valid:true, decoded}
            
        }catch(err){
        
            return{valid:false, error:err.name, message:err.message }

        }
    }

    verifyRefreshToken(token)
    {
        try{
            const decoded = jwt.verify(token, this.jwtRefreshKey)
            
            return {valid:true, decoded}
            
        }catch(err){
        
            return{valid:false, error:err.name, message:err.message }

        }
    }

    //for express middleware
    generateNewTokenMiddleware = (req,res,next)=>{

        const refreshToken = req.cookies.refreshToken;

        const result = this.verifyRefreshToken(refreshToken);

        if(!result.valid)
        {
            return res.status(401).json({
                error:'Refresh token no longer valid',
                code:'REFRESH_TOKEN_INVALID'
            })
        }

        const newToken = this.generateToken(result.decoded.username);
        
        req.token = newToken;
        next();
    }

    verifyTokenMiddleware = (req,res,next)=>{
        
        const authHeader = req.headers['authorization'];

        if(!authHeader)
        {
            return res.status(401).json({
                error:'No authorization header',
                code:'NO_AUTH'
            })
        }
         
        const token = authHeader.split(' ')[1];

        if(!token)
        {
            return res.status(401).json({
                error:'No token provided',
                code:'NO_TOKEN'
            })
        }

        const result = this.verifyToken(token);

        if(!result.valid)
        {
            if(result.error == 'TokenExpiredError')
            {
                return res.status(401).json({
                    error:'Token expired',
                    code:'TOKEN_EXPIRED'
                })
            }

            return res.status(401).json({
                error:'Invalid Token',
                code:'TOKEN_INVALID'
            })
        }

        req.username = result.decoded.username;

        next()                      
    }
}

const jwtService = new jwtServices();
module.exports = jwtService;