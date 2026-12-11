<?php

declare(strict_types=1);

namespace Tests\Unit;

use InvalidArgumentException;
use Naf\Auth\Ldap\LdapFixture;
use Naf\Auth\Ldap\NativeDirectory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;

final class NativeDirectoryTest extends TestCase
{
    private string $caFile;

    protected function setUp(): void
    {
        $file = tempnam(sys_get_temp_dir(), 'naf-ca-contract-');
        self::assertIsString($file, 'cannot create the temporary CA fixture');
        file_put_contents($file, 'fixture');
        $this->caFile = $file;
    }

    protected function tearDown(): void
    {
        @unlink($this->caFile);
    }

    private function configuration(array $overrides = []): array
    {
        return array_replace([
            'url'          => 'ldaps://directory.example.test',
            'baseDn'       => 'dc=example,dc=test',
            'bindDn'       => 'cn=service',
            'bindPassword' => 'fixture',
            'caFile'       => $this->caFile,
        ], $overrides);
    }

    public static function acceptedConfigurations(): array
    {
        return [
            'ldaps'                => [[]],
            'anonymous search'     => [['bindDn' => '', 'bindPassword' => '']],
            'ldap with trailing /' => [['url' => 'ldap://directory.example.test/']],
            'shortest timeout'     => [['timeout' => 1]],
            'longest timeout'      => [['timeout' => 30]],
        ];
    }

    #[DataProvider('acceptedConfigurations')]
    public function testAValidConfigurationIsAcceptedWithoutConnecting(array $overrides): void
    {
        $directory = new NativeDirectory(...$this->configuration($overrides));

        self::assertInstanceOf(NativeDirectory::class, $directory);
    }

    public static function rejectedConfigurations(): array
    {
        return [
            'unsupported scheme'   => [['url' => 'http://directory']],
            'missing host'         => [['url' => 'ldap:///']],
            'embedded credentials' => [['url' => 'ldap://user:secret@directory']],
            'embedded base DN'     => [['url' => 'ldaps://directory/dc=example']],
            'query string'         => [['url' => 'ldaps://directory?filter=uid']],
            'fragment'             => [['url' => 'ldaps://directory#fragment']],
            'empty base DN'        => [['baseDn' => '']],
            'empty bind DN'        => [['bindDn' => '']],
            'empty bind password'  => [['bindPassword' => '']],
            'invalid username'     => [['usernameAttribute' => 'uid)(objectClass=*']],
            'invalid subject'      => [['subjectAttribute' => 'entryUUID)']],
            'timeout too short'    => [['timeout' => 0]],
            'timeout too long'     => [['timeout' => 31]],
            'empty filter'         => [['allowedFilter' => '']],
            'missing filter start' => [['allowedFilter' => 'objectClass=inetOrgPerson)']],
            'missing filter end'   => [['allowedFilter' => '(objectClass=inetOrgPerson']],
        ];
    }

    #[DataProvider('rejectedConfigurations')]
    public function testAnUnsafeConfigurationIsRefused(array $overrides): void
    {
        $this->expectException(InvalidArgumentException::class);

        new NativeDirectory(...$this->configuration($overrides));
    }

    public function testACaFileThatIsNotThereIsRefused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new NativeDirectory(...$this->configuration(['caFile' => $this->caFile . '.missing']));
    }

    public static function anonymousLookupLogins(): array
    {
        return [
            'correct password' => ['account-password', 'immutable-uuid'],
            'wrong password'   => ['wrong', null],
            'empty password'   => ['', null],
        ];
    }

    #[DataProvider('anonymousLookupLogins')]
    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testAnonymousLookupStillRequiresAUserBind(string $password, ?string $expectedSubject): void
    {
        require __DIR__ . '/../Fixtures/LdapFunctions.php';

        $directory     = new NativeDirectory(...$this->configuration(['bindDn' => '', 'bindPassword' => '']));
        $expectedBinds = $password === '' ? [] : [['', ''], [LdapFixture::USER_DN, $password]];

        self::assertSame($expectedSubject, $directory->authenticate('alice', $password));
        self::assertSame($expectedBinds, LdapFixture::$binds);
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testSubjectLookupCanUseAnAnonymousBind(): void
    {
        require __DIR__ . '/../Fixtures/LdapFunctions.php';

        $directory = new NativeDirectory(...$this->configuration(['bindDn' => '', 'bindPassword' => '']));

        self::assertTrue($directory->hasSubject('immutable-uuid'));
        self::assertSame([['', '']], LdapFixture::$binds);
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testAnEntryWithoutAUserDnCannotAuthenticate(): void
    {
        require __DIR__ . '/../Fixtures/LdapFunctions.php';

        $directory            = new NativeDirectory(...$this->configuration(['bindDn' => '', 'bindPassword' => '']));
        LdapFixture::$entryDn = '';

        self::assertNull($directory->authenticate('alice', 'account-password'));
        self::assertSame([['', '']], LdapFixture::$binds);
    }
}
