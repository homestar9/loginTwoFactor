/**
 * CapturingSender
 *
 * A sender for specs. Instead of sending anything it records each code, so a spec can read
 * the code a user "received". One shared instance: call reset() at the start of a spec.
 *
 *  - `sends`   every call, oldest first: `{ methodId, destination, code }`
 *  - `failing` when true, send() returns false, as a refused or failed delivery does
 *  - `ready`   what isReady() answers
 */
component singleton {

    this.sends   = [];
    this.failing = false;
    this.ready   = true;

    /**
     * reset
     * Forgets every send and makes the sender ready and working again.
     */
    CapturingSender function reset() {
        this.sends   = [];
        this.failing = false;
        this.ready   = true;
        return this;
    }

    /**
     * send
     *
     * @user        The host's user object.
     * @methodId    "email" or "sms".
     * @destination The address or number.
     * @code        The code.
     */
    boolean function send( required any user, required string methodId, required string destination, required string code ) {
        this.sends.append( { "methodId" : arguments.methodId, "destination" : arguments.destination, "code" : arguments.code } );
        return !this.failing;
    }

    /**
     * isReady
     */
    boolean function isReady() {
        return this.ready;
    }

    /**
     * lastCode
     * The code of the most recent send, or "" when nothing was sent.
     */
    string function lastCode() {
        return this.sends.len() ? this.sends[ this.sends.len() ].code : "";
    }

}
