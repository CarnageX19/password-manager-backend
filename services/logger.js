function getCurrentFormatted(){
    const now = Date.now();

    const formatted = new Intl.DateTimeFormat('en-IN', {
        timeZone: 'Asia/Kolkata',
        day: 'numeric',
        month: 'long',
        year: 'numeric',
        hour: 'numeric',
        minute: '2-digit',
        hour12: true,
        timeZoneName: 'short'
    }).format(new Date(now));

    return `[${formatted}]`;
}

function log(error=false,...args) {
    const formatted = args.map(arg => {
        if (arg !== null && typeof arg === "object") {
            return JSON.stringify(arg, null, 2);
        }

        return String(arg);
    }).join(" ");

    if(!error)
        console.log(`${getCurrentFormatted()} ${formatted}`);
    console.error(`${getCurrentFormatted()} ${formatted}`);
}

function logError(args)
{
    return log(true,args);
}

module.exports = {log, logError};