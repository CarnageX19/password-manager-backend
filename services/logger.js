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

function logger(str)
{
    console.log(`${getCurrentFormatted()} ${str}`);
}

module.exports = logger;