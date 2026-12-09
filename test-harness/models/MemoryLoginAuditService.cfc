/**
 * An in-memory audit service for the harness, so `cblogin` needs no tables here.
 * It records attempts and never blocks anyone.
 */
component implements="cblogin.interfaces.ILoginAuditService" singleton {

    variables.attempts = [];

    /**
     * getActiveBlock
     *
     * @ipAddress The IP address to check.
     */
    public struct function getActiveBlock( required string ipAddress ) {
        return { "active" : false, "unblockDate" : "", "timeRemaining" : "0 Seconds" };
    }

    /**
     * countRecentFailures
     *
     * @ipAddress     The IP address.
     * @withinSeconds The window size in seconds.
     */
    public numeric function countRecentFailures( required string ipAddress, required numeric withinSeconds ) {
        return 0;
    }

    /**
     * recordAttempt
     *
     * @username  The submitted username.
     * @ipAddress The source IP address.
     * @success   Whether the attempt succeeded.
     * @event     The ColdBox event.
     * @message   A short description.
     */
    public void function recordAttempt(
        required string username,
        required string ipAddress,
        required boolean success,
        required string event,
        required string message
    ) {
        variables.attempts.append( { "username" : arguments.username, "success" : arguments.success, "message" : arguments.message } );
    }

    /**
     * blockIp
     *
     * @ipAddress       The IP address.
     * @durationSeconds How long to block.
     */
    public struct function blockIp( required string ipAddress, required numeric durationSeconds ) {
        return getActiveBlock( arguments.ipAddress );
    }

    /**
     * getAttempts
     * Every attempt recorded so far, for specs.
     */
    public array function getAttempts() {
        return variables.attempts;
    }

}
