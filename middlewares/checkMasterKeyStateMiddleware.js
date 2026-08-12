const log = require('../services/logger.js')

function checkMasterKeyStateMiddleware(req, res, next)
{
    const { masterKey } = req.body;

    req.masterKey = masterKey;

    //trim() method removes whitespace from both ends of a string, if after trim
    //string is empty, then masterKey is empty
    if (masterKey == null){
        req.verified = false;
        log(`Master key is null`);
    }
    else{
        req.verified = true;
        log(`masterKey recived: ${masterKey}`)
    }

    next();
}

module.exports = checkMasterKeyStateMiddleware;