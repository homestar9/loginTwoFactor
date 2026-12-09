/**
 * The shipped senders: MailSender (through cbmailservices, kept in memory by the harness)
 * and TwilioSender (only the request it would send; nothing goes to Twilio).
 */
component extends="tests.resources.BaseSpec" {

    /**
     * buildSender
     *
     * A sender wired by WireBox, with its own copy of the module settings.
     *
     * @path     The component path.
     * @settings Settings to change in the copy.
     */
    private any function buildSender( required string path, struct settings = {} ) {
        var sender = createMock( arguments.path );
        getWireBox().autowire( target = sender, targetID = arguments.path );

        var copy = duplicate( getInstance( "coldbox:moduleSettings:loginTwoFactor" ) );
        copy.append( arguments.settings );
        sender.$property( propertyName = "settings", mock = copy );
        return sender;
    }

    function run() {

        describe( "MailSender", function() {

            beforeEach( function() {
                transit = getInstance( "MailService@cbmailservices" ).getDefaultMailer().transit.reset();
                sender  = buildSender( "loginTwoFactor.models.senders.MailSender" );
            } );

            it( "is ready when cbmailservices is installed", function() {
                expect( sender.isReady() ).toBeTrue();
            } );

            it( "emails the code to the address, with the issuer in the subject", function() {
                expect( sender.send( harnessUser(), "email", "someone@example.com", "024681" ) ).toBeTrue();

                expect( transit.hasMessage( function( mail ) {
                    return mail.to == "someone@example.com"
                        && mail.subject == "Your loginTwoFactor harness sign-in code"
                        && mail.body contains "024681"
                        && mail.from == "harness@example.com";
                } ) ).toBeTrue();
            } );

            it( "uses the from address in its settings", function() {
                sender = buildSender( "loginTwoFactor.models.senders.MailSender", { "email" : { "from" : "security@example.com" } } );

                sender.send( harnessUser(), "email", "someone@example.com", "024681" );

                expect( transit.hasMessage( function( mail ) {
                    return mail.from == "security@example.com";
                } ) ).toBeTrue();
            } );

            it( "says so when the mail could not be sent", function() {
                expect( sender.send( harnessUser(), "email", "", "024681" ) ).toBeFalse();
            } );

        } );

        describe( "TwilioSender", function() {

            beforeEach( function() {
                twilio = { "accountSid" : "AC0123456789abcdef", "authToken" : "secret-token", "from" : "+14155550100" };
                sender = buildSender( "loginTwoFactor.models.senders.TwilioSender", { "twilio" : twilio } );
            } );

            it( "is ready only when the account, the token and the sender are all set", function() {
                expect( sender.isReady() ).toBeTrue();

                for ( var key in [ "accountSid", "authToken", "from" ] ) {
                    var partial    = duplicate( twilio );
                    partial[ key ] = "";
                    expect( buildSender( "loginTwoFactor.models.senders.TwilioSender", { "twilio" : partial } ).isReady() ).toBeFalse( key );
                }
            } );

            it( "posts the message to the account's Messages endpoint with basic authentication", function() {
                var built = sender.buildRequest( "+447700900123", "024681" );

                expect( built.url ).toBe( "https://api.twilio.com/2010-04-01/Accounts/AC0123456789abcdef/Messages.json" );
                expect( built.headers.Authorization ).toBe( "Basic " & toBase64( "AC0123456789abcdef:secret-token" ) );
                expect( built.headers[ "Content-Type" ] ).toBe( "application/x-www-form-urlencoded" );
            } );

            it( "encodes the plus signs of the numbers, and puts the code in the text", function() {
                var body   = sender.buildRequest( "+447700900123", "024681" ).body;
                var fields = {};
                for ( var pair in listToArray( body, "&" ) ) {
                    fields[ listFirst( pair, "=" ) ] = urlDecode( listRest( pair, "=" ) );
                }

                expect( body ).toInclude( "To=%2B447700900123" );
                expect( body ).toInclude( "From=%2B14155550100" );
                expect( fields.To ).toBe( "+447700900123" );
                expect( fields.Body ).toBe( "Your loginTwoFactor harness sign-in code is 024681. It expires in 10 minutes." );
            } );

            it( "sends from a Messaging Service when one is named", function() {
                twilio.from = "MG0123456789abcdef";
                var body    = buildSender( "loginTwoFactor.models.senders.TwilioSender", { "twilio" : twilio } ).buildRequest( "+447700900123", "024681" ).body;

                expect( body ).toInclude( "MessagingServiceSid=MG0123456789abcdef" );
                expect( body ).notToInclude( "From=" );
            } );

        } );

    }

}
