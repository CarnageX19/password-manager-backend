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
}

const jwtService = new jwtServices();
module.exports = jwtService;