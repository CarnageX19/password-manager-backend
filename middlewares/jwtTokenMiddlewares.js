const jwtTokenService = require('../services/jwtServices.js')

//for express middleware
function generateNewTokenMiddleware(req,res,next){

    const refreshToken = req.cookies.refreshToken;

    const result = jwtTokenService.verifyRefreshToken(refreshToken)

    if(!result.valid)
    {
        return res.status(401).json({
            error:'Refresh token no longer valid',
            code:'REFRESH_TOKEN_INVALID'
        })
    }

    const newToken = jwtTokenService.generateToken(result.decoded.username);
        
        req.token = newToken;
        req.username = result.decoded.username;
        next();
    }

function verifyTokenMiddleware(req,res,next){
        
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

        const result = jwtTokenService.verifyToken(token);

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


module.exports = {
    verifyTokenMiddleware,
    generateNewTokenMiddleware
};