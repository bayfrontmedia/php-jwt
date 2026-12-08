<?php

namespace Bayfront\JWT\Tests;

use Bayfront\JWT\Jwt;
use Bayfront\JWT\TokenException;
use PHPUnit\Framework\TestCase;

class JwtTest extends TestCase
{

    private const SECRET = 'test-secret';

    private Jwt $jwt;

    protected function setUp(): void
    {
        $this->jwt = new Jwt(self::SECRET);
    }

    /**
     * Encode a token with the given payload using a new instance.
     *
     * @param array<string, mixed> $payload
     *
     * @return string
     */
    private function token(array $payload): string
    {
        return (new Jwt(self::SECRET))->encode($payload);
    }

    private function expectTokenException(string $message): void
    {
        $this->expectException(TokenException::class);
        $this->expectExceptionMessage($message);
    }

    /*
     * ############################################################
     * createSecret
     * ############################################################
     */

    public function testCreateSecretReturnsHexOfTwiceTheLength(): void
    {
        $secret = Jwt::createSecret();

        $this->assertSame(64, strlen($secret));
        $this->assertTrue(ctype_xdigit($secret));
        $this->assertSame(16, strlen(Jwt::createSecret(8)));
        $this->assertNotSame($secret, Jwt::createSecret());
    }

    /*
     * ############################################################
     * Header and payload
     * ############################################################
     */

    public function testDefaultHeader(): void
    {
        $this->assertSame(['typ' => 'JWT', 'alg' => 'HS256'], $this->jwt->getHeader());
    }

    public function testSetAndRemoveHeader(): void
    {
        $this->jwt->setHeader(['cty' => 'custom', 'typ' => 'at+jwt']);

        $this->assertSame(['typ' => 'at+jwt', 'alg' => 'HS256', 'cty' => 'custom'], $this->jwt->getHeader());

        $this->jwt->removeHeader('cty')->removeHeader('missing');

        $this->assertSame(['typ' => 'at+jwt', 'alg' => 'HS256'], $this->jwt->getHeader());
    }

    public function testRemoveHeaderWithNullValue(): void
    {
        $this->jwt->setHeader(['x' => null])->removeHeader('x');

        $this->assertArrayNotHasKey('x', $this->jwt->getHeader());
    }

    public function testSetRemoveAndClearPayload(): void
    {
        $this->jwt->setPayload(['a' => 1, 'b' => 2])->setPayload(['b' => 3]);

        $this->assertSame(['a' => 1, 'b' => 3], $this->jwt->getPayload());

        $this->jwt->removePayload('a')->removePayload('missing');

        $this->assertSame(['b' => 3], $this->jwt->getPayload());

        $this->jwt->setPayload(['x' => null])->removePayload('x');

        $this->assertArrayNotHasKey('x', $this->jwt->getPayload());

        $this->assertSame([], $this->jwt->clearPayload()->getPayload());
    }

    public function testClaimSetters(): void
    {
        $this->jwt->aud('aud')->exp(3)->iat(1)->iss('iss')->jti('jti')->nbf(2)->sub('sub');

        $this->assertSame([
            'aud' => 'aud',
            'exp' => 3,
            'iat' => 1,
            'iss' => 'iss',
            'jti' => 'jti',
            'nbf' => 2,
            'sub' => 'sub'
        ], $this->jwt->getPayload());
    }

    /*
     * ############################################################
     * Encode and decode
     * ############################################################
     */

    public function testEncodeDecodeRoundTrip(): void
    {
        $now = time();

        $token = $this->jwt->iat($now)->nbf($now)->exp($now + 60)->encode(['user_id' => 10]);

        $this->assertMatchesRegularExpression('/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/', $token);

        $decoded = (new Jwt(self::SECRET))->decode($token);

        $this->assertSame(['typ' => 'JWT', 'alg' => 'HS256'], $decoded['header']);
        $this->assertSame(['iat' => $now, 'nbf' => $now, 'exp' => $now + 60, 'user_id' => 10], $decoded['payload']);
        $this->assertSame(explode('.', $token)[2], $decoded['signature']);
    }

    public function testEncodeIsUnpadded(): void
    {
        foreach (['a', 'ab', 'abc', 'abcd'] as $value) {
            $this->assertStringNotContainsString('=', $this->token(['v' => $value]));
        }
    }

    public function testEncodeSubstitutesInvalidUtf8(): void
    {
        $decoded = $this->jwt->decode($this->token(['a' => "\xB1"]));

        $this->assertSame(['a' => "\u{FFFD}"], $decoded['payload']);
    }

    public function testRfc7519ExampleSignature(): void
    {
        // RFC 7515, appendix A.1 (the JWS used in RFC 7519, section 3.1)

        $key = base64_decode(strtr('AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow', '-_', '+/'));

        $token = 'eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9'
            . '.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ'
            . '.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

        $jwt = new Jwt($key);

        $jwt->validateSignature($token);

        $decoded = $jwt->decode($token, false);

        $this->assertSame([
            'iss' => 'joe',
            'exp' => 1300819380,
            'http://example.com/is_root' => true
        ], $decoded['payload']);

        $this->expectTokenException('Invalid exp claim');

        $jwt->decode($token);
    }

    public function testDecodeAcceptsAuthorizationHeader(): void
    {
        $token = $this->token(['a' => 1]);

        foreach (["Bearer $token", "bearer $token", "BEARER  $token", " $token\n", "Bearer $token\r\n"] as $value) {
            $this->assertSame(['a' => 1], $this->jwt->decode($value)['payload']);
        }
    }

    public function testDecodeWithoutValidation(): void
    {
        $token = $this->token(['exp' => time() - 60]);

        $parts = explode('.', $token);
        $tampered = $parts[0] . '.' . $parts[1] . '.invalid';

        $this->assertSame('invalid', $this->jwt->decode($tampered, false)['signature']);
    }

    public function testDecodeInvalidBase64WithoutValidation(): void
    {
        $this->assertSame(['header' => null, 'payload' => null, 'signature' => 'a'], $this->jwt->decode('a.a.a', false));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function invalidStructureProvider(): array
    {
        return [
            'empty' => [''],
            'one segment' => ['abc'],
            'two segments' => ['a.b'],
            'four segments' => ['a.b.c.d']
        ];
    }

    /**
     * @dataProvider invalidStructureProvider
     */
    public function testInvalidStructure(string $token): void
    {
        $this->expectTokenException('Invalid structure');

        $this->jwt->decode($token, false);
    }

    /*
     * ############################################################
     * Signature
     * ############################################################
     */

    public function testValidateSignatureReturnsSelf(): void
    {
        $this->assertSame($this->jwt, $this->jwt->validateSignature($this->token(['a' => 1])));
    }

    public function testWrongSecret(): void
    {
        $this->expectTokenException('Invalid signature');

        (new Jwt('other-secret'))->decode($this->token(['a' => 1]));
    }

    public function testTamperedPayload(): void
    {
        $parts = explode('.', $this->token(['admin' => false]));
        $parts[1] = rtrim(strtr(base64_encode('{"admin":true}'), '+/', '-_'), '=');

        $this->expectTokenException('Invalid signature');

        $this->jwt->validateSignature(implode('.', $parts));
    }

    public function testLooselyEqualSignatureIsInvalid(): void
    {
        $this->expectTokenException('Invalid signature');

        $this->jwt->validateSignature('a.b.0e1');
    }

    /*
     * ############################################################
     * Claims
     * ############################################################
     */

    public function testValidateClaimsReturnsSelf(): void
    {
        $this->assertSame($this->jwt, $this->jwt->validateClaims($this->token(['a' => 1])));
    }

    public function testClaimsWithinLeeway(): void
    {
        $now = time();

        $token = $this->token(['iat' => $now + 5, 'nbf' => $now + 5, 'exp' => $now + 5]);

        $this->jwt->validateClaims($token);

        $this->addToAssertionCount(1);
    }

    public function testNumericStringAndNullClaims(): void
    {
        $now = time();

        $this->jwt->validateClaims($this->token(['iat' => (string)$now, 'exp' => (string)($now + 60), 'nbf' => null]));

        $this->addToAssertionCount(1);
    }

    public function testNonArrayPayloadSkipsClaims(): void
    {
        $token = 'e30.' . rtrim(strtr(base64_encode('"x"'), '+/', '-_'), '=') . '.sig';

        $this->jwt->validateClaims($token);

        $this->addToAssertionCount(1);
    }

    /**
     * @return array<string, array{array<string, mixed>, string}>
     */
    public static function invalidClaimsProvider(): array
    {
        $now = time();

        return [
            'iat in future' => [['iat' => $now + 60], 'Invalid iat claim'],
            'nbf in future' => [['nbf' => $now + 60], 'Invalid nbf claim'],
            'exp in past' => [['exp' => $now - 1], 'Invalid exp claim'],
            'exp now' => [['exp' => $now], 'Invalid exp claim'],
            'exp non-numeric string' => [['exp' => 'never'], 'Invalid exp claim'],
            'exp array' => [['exp' => [1]], 'Invalid exp claim'],
            'exp boolean' => [['exp' => true], 'Invalid exp claim'],
            'iat non-numeric' => [['iat' => 'abc'], 'Invalid iat claim'],
            'nbf non-numeric' => [['nbf' => 'abc'], 'Invalid nbf claim']
        ];
    }

    /**
     * @dataProvider invalidClaimsProvider
     *
     * @param array<string, mixed> $payload
     */
    public function testInvalidClaims(array $payload, string $message): void
    {
        $token = $this->token($payload);

        try {
            $this->jwt->validateClaims($token);
            $this->fail('validateClaims did not throw');
        } catch (TokenException $e) {
            $this->assertSame($message, $e->getMessage());
        }

        $this->expectTokenException($message);

        $this->jwt->decode($token);
    }

    public function testSignatureIsValidatedBeforeClaims(): void
    {
        $this->expectTokenException('Invalid signature');

        (new Jwt('other-secret'))->decode($this->token(['exp' => 1]));
    }

}
