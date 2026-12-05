/**
 * Base class for every spec in the harness. ColdBox is loaded once and kept for the request.
 */
component extends="coldbox.system.testing.BaseTestCase" appMapping="/" {

    this.loadColdBox   = true;
    this.unloadColdBox = false;

    /**
     * Run before all specs in a bundle.
     */
    function beforeAll() {
        super.beforeAll();
    }

}
