/**
 * Harness home page.
 */
component {

    /**
     * index
     *
     * @event The request context.
     * @rc    The request collection.
     * @prc   The private request collection.
     */
    any function index( event, rc, prc ) {
        event.setView( "main/index" );
    }

}
