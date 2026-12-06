/**
 * Runs the storage compliance test against MemoryTwoFactorStorage.
 */
component extends="tests.resources.ITwoFactorStorageComplianceTest" {

    private any function getStorage() {
        return new loginTwoFactor.models.storage.MemoryTwoFactorStorage();
    }

}
