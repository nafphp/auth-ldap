<?php

declare(strict_types=1);

namespace Tests\Unit;

use InvalidArgumentException;
use Naf\Auth\Ldap\LdapFixture;
use Naf\Auth\Ldap\NativeDirectory;
use Naf\Auth\Ldap\PosixGroup;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use RuntimeException;

#[RunTestsInSeparateProcesses]
#[PreserveGlobalState(false)]
final class PosixGroupTest extends TestCase
{
    private const BASE = 'ou=groups,dc=test';

    protected function setUp(): void
    {
        require __DIR__ . '/../Fixtures/LdapFunctions.php';
    }

    private function directory(?PosixGroup $group): NativeDirectory
    {
        return new NativeDirectory(
            url: 'ldaps://directory.example.test',
            baseDn: 'ou=people,dc=test',
            bindDn: 'cn=service',
            bindPassword: 'fixture',
            caFile: __FILE__,
            usernameAttribute: 'mail',
            allowedFilter: '(objectClass=posixAccount)',
            requiredGroup: $group,
        );
    }

    public function testMembershipFollowsTheDirectoryUidOnLoginAndSessionRestoration(): void
    {
        $directory  = $this->directory(new PosixGroup(self::BASE, 'team'));
        $membership = [self::BASE, '(&(objectClass=posixGroup)(cn=team)(memberUid=alice))', ['1.1']];

        self::assertSame('immutable-uuid', $directory->authenticate('alias@example.test', 'account-password'));
        self::assertSame([['cn=service', 'fixture'], [LdapFixture::USER_DN, 'account-password']], LdapFixture::$binds);
        self::assertTrue($directory->hasSubject('immutable-uuid'));
        self::assertSame([
            ['ou=people,dc=test', '(&(objectClass=posixAccount)(mail=alias@example.test))', ['entryUUID', 'uid']],
            $membership,
            ['ou=people,dc=test', '(&(objectClass=posixAccount)(entryUUID=immutable-uuid))', ['entryUUID', 'uid']],
            $membership,
        ], LdapFixture::$searches);

        LdapFixture::$groupMatches = 0;
        self::assertFalse($directory->hasSubject('immutable-uuid'));
        self::assertNull($directory->authenticate('alias@example.test', 'account-password'));
        self::assertCount(5, LdapFixture::$binds);
        self::assertSame(8, LdapFixture::$freed);
    }

    public function testMembershipDoesNotReplacePasswordVerification(): void
    {
        $directory = $this->directory(new PosixGroup(self::BASE, 'team'));

        self::assertNull($directory->authenticate('alias@example.test', 'wrong'));
        self::assertCount(2, LdapFixture::$binds);
    }

    public function testFilterEscapesValuesAndUsesTheConfiguredMembershipAttribute(): void
    {
        LdapFixture::$uids = ['a*(b)'];
        $directory         = $this->directory(new PosixGroup(self::BASE, 'team*', 'unixMember'));

        self::assertTrue($directory->hasSubject('immutable-uuid'));
        self::assertSame('(&(objectClass=posixGroup)(cn=team\2a)(unixMember=a\2a\28b\29))', LdapFixture::$searches[1][1]);
    }

    #[TestWith([[]])]
    #[TestWith([['']])]
    #[TestWith([['alice', 'alias']])]
    public function testRequiresOneReadableUid(array $uids): void
    {
        LdapFixture::$uids = $uids;
        $directory         = $this->directory(new PosixGroup(self::BASE, 'team'));

        self::assertNull($directory->authenticate('alias@example.test', 'account-password'));
        self::assertFalse($directory->hasSubject('immutable-uuid'));
        self::assertCount(2, LdapFixture::$searches);
    }

    public function testAmbiguousGroupIsRefused(): void
    {
        LdapFixture::$groupMatches = 2;

        self::assertFalse($this->directory(new PosixGroup(self::BASE, 'team'))->hasSubject('immutable-uuid'));
    }

    public function testPartialResultCannotGrantAccess(): void
    {
        LdapFixture::$groupCode = 4;
        $directory              = $this->directory(new PosixGroup(self::BASE, 'team'));

        try {
            $directory->authenticate('alias@example.test', 'account-password');
            self::fail('Expected an incomplete LDAP search to fail.');
        } catch (RuntimeException $error) {
            self::assertSame('LDAP search incomplete.', $error->getMessage());
            self::assertSame(2, LdapFixture::$freed);
            self::assertSame([['cn=service', 'fixture']], LdapFixture::$binds);
        }
    }

    public function testNoGroupNeedsNoUidOrSecondSearch(): void
    {
        LdapFixture::$uids = [];

        self::assertTrue($this->directory(null)->hasSubject('immutable-uuid'));
        self::assertCount(1, LdapFixture::$searches);
        self::assertSame(['entryUUID'], LdapFixture::$searches[0][2]);
    }

    #[TestWith([' ', 'team', 'memberUid'])]
    #[TestWith([self::BASE, '', 'memberUid'])]
    #[TestWith([self::BASE, "team\0", 'memberUid'])]
    #[TestWith([self::BASE, 'team', 'memberUid)(uid'])]
    public function testIncompleteOrInvalidConfigurationIsRejected(string $base, string $name, string $attribute): void
    {
        $this->expectException(InvalidArgumentException::class);

        new PosixGroup($base, $name, $attribute);
    }
}
