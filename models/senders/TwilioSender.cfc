/**
 * TwilioSender
 *
 * Texts a sign-in code through Twilio's message API, called directly with cfhttp, so no
 * library is needed. It follows interfaces/ITwoFactorSender.cfc.
 *
 * Settings used:
 *
 *  - `twilio.accountSid`: the account id, "AC...".
 *  - `twilio.authToken`:  the account's auth token. Keep it in the environment, not in code.
 *  - `twilio.from`:       the sending phone number in E.164 form ("+14155550123"), or the id
 *                         of a Messaging Service ("MG...").
 *  - `issuer` and `codeMinutes`, in the message text.
 *
 * The module creates and checks its own codes. It does not use Twilio Verify, which keeps its
 * own codes, so lockout and expiry stay in one place for every method.
 */
component singleton {

    property name="settings" inject="coldbox:moduleSettings:loginTwoFactor";
    property name="log"      inject="logbox:logger:{this}";

    variables.API_ROOT = "https://api.twilio.com/2010-04-01/Accounts/";

    /**
     * send
     *
     * @user        The host's user object.
     * @methodId    "sms".
     * @destination The phone number in E.164 form.
     * @code        The code.
     */
    boolean function send( required any user, required string methodId, required string destination, required string code ) {
        var status = post( buildRequest( arguments.destination, arguments.code ) );
        return status.statusCode >= 200 && status.statusCode < 300;
    }

    /**
     * isReady
     *
     * True when the account id, the token and the sender are all set. It never throws.
     */
    boolean function isReady() {
        var twilio = variables.settings.twilio;
        return len( trim( twilio.accountSid ) ) && len( trim( twilio.authToken ) ) && len( trim( twilio.from ) );
    }

    /**
     * buildRequest
     *
     * Returns the HTTP request that sends one message, as `{ url, headers, body }`. Kept
     * apart from post() so it can be checked without calling Twilio.
     *
     * @destination The phone number in E.164 form.
     * @code        The code.
     */
    struct function buildRequest( required string destination, required string code ) {
        var twilio = variables.settings.twilio;
        var sid    = trim( twilio.accountSid );
        var from   = trim( twilio.from );
        var issuer = trim( variables.settings.issuer );
        var text   = "Your #len( issuer ) ? issuer & " " : ""#sign-in code is #arguments.code#. It expires in #variables.settings.codeMinutes# minutes.";

        // A Messaging Service id is sent under its own field name.
        var fromField = left( from, 2 ) == "MG" ? "MessagingServiceSid" : "From";

        // encodeForURL() turns "+" into "%2B"; a bare "+" in a form body means a space.
        var body = "To=" & encodeForURL( arguments.destination )
            & "&" & fromField & "=" & encodeForURL( from )
            & "&Body=" & encodeForURL( text );

        return {
            "url"     : variables.API_ROOT & encodeForURL( sid ) & "/Messages.json",
            "headers" : {
                "Authorization" : "Basic " & binaryEncode( charsetDecode( sid & ":" & trim( twilio.authToken ), "utf-8" ), "base64" ),
                "Content-Type"  : "application/x-www-form-urlencoded"
            },
            "body"    : body
        };
    }

    /**
     * post
     *
     * Sends the request and returns `{ statusCode }`. Logs a failure with the HTTP status and
     * Twilio's error code only: the response body can contain the phone number.
     *
     * @httpRequest What buildRequest() returned.
     */
    private struct function post( required struct httpRequest ) {
        var response = {};

        cfhttp( url = arguments.httpRequest.url, method = "POST", timeout = 10, result = "local.response" ) {
            for ( var name in arguments.httpRequest.headers ) {
                cfhttpparam( type = "header", name = name, value = arguments.httpRequest.headers[ name ] );
            }
            cfhttpparam( type = "body", value = arguments.httpRequest.body );
        }

        // The status arrives as "201 Created" on some engines and 201 on others.
        var statusCode = val( local.response.statusCode ?: 0 );

        if ( statusCode < 200 || statusCode >= 300 ) {
            var errorCode = "";
            try {
                var content = toString( local.response.fileContent ?: "" );
                if ( isJSON( content ) ) {
                    var parsed = deserializeJSON( content );
                    if ( isStruct( parsed ) && parsed.keyExists( "code" ) && isSimpleValue( parsed.code ) ) {
                        errorCode = parsed.code;
                    }
                }
            } catch ( any e ) {
                // The error code only helps the log; go on without it.
                errorCode = "";
            }
            variables.log.error( "loginTwoFactor: Twilio refused a text message. HTTP status [#statusCode#], Twilio error code [#errorCode#]." );
        }

        return { "statusCode" : statusCode };
    }

}
