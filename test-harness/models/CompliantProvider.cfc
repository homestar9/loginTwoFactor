/**
 * CompliantProvider
 *
 * The shipped provider declares no `implements`, so the module works without `login`
 * installed. `login`'s compliance test asks for the interface, so the harness adds it here.
 * Every engine then also checks the provider's method signatures against the real interface.
 */
component
    extends="loginTwoFactor.models.TwoFactorProvider"
    implements="login.interfaces.ITwoFactorProvider"
    singleton
{
}
