const log = require('../services/logger.js')

function checkMasterKeyStateMiddleware(req, res, next)
{
    const { masterKey } = req.body;
    const username = req.username;
    req.masterKey = masterKey;

    //trim() method removes whitespace from both ends of a string, if after trim
    //string is empty, then masterKey is empty
    if (masterKey == null){
        req.verified = false;
        log(`${username} Provided no master key`)
    }
    else{
        req.verified = true;
        log(`${username} Provided a master key`)
    }

    next();
}

module.exports = checkMasterKeyStateMiddleware;