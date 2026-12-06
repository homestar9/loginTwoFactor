/**
 * Records every onTwoFactorEnrolled announcement so specs can check them.
 * Set `failing` to make the listener throw.
 */
component {

    this.calls   = [];
    this.failing = false;

    /**
     * configure
     */
    function configure() {
    }

    /**
     * onTwoFactorEnrolled
     *
     * @event The request context.
     * @data  What the service announced: { user, userId, methodId }.
     */
    function onTwoFactorEnrolled( event, data ) {
        this.calls.append( { "userId" : arguments.data.userId, "methodId" : arguments.data.methodId } );
        if ( this.failing ) {
            throw( type = "EnrolmentSpy.Failing", message = "The spy was told to fail." );
        }
    }

}
