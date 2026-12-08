<?php /** @noinspection PhpPluralMixedCanBeReplacedWithArrayInspection */

namespace Bayfront\JWT;

use Exception;

class Jwt
{

    /**
     * Seconds of leeway allowed when validating the "iat" and "nbf" claims
     * to account for time drift.
     */
    protected const LEEWAY = 10;

    protected string $secret;

    public function __construct(string $secret)
    {
        $this->secret = $secret;
    }

    /**
     * Sign the data using with the secret using the HS256 algorithm.
     *
     * (Future versions of this library may support additional algorithms)
     *
     * @param string $data
     * @return string
     */
    protected function _sign(string $data): string
    {
        return hash_hmac('sha256', $data, $this->secret, true);
    }

    /**
     * Base64Url encode a string.
     *
     * @param string $string
     * @return string
     */
    protected function _base64UrlEncode(string $string): string
    {
        return rtrim(strtr(base64_encode($string), '+/', '-_'), '=');
    }

    /**
     * Base64Url decode a string.
     *
     * @param string $string
     * @return string
     */
    protected function _base64UrlDecode(string $string): string
    {
        return (string)base64_decode(strtr($string, '-_', '+/'));
    }

    /**
     * JSON encode an array.
     *
     * Invalid UTF-8 characters are substituted. If the array still cannot be encoded,
     * an empty string is returned.
     *
     * @param array<mixed> $array
     * @return string
     */
    private function jsonEncode(array $array): string
    {
        $json = json_encode($array, JSON_INVALID_UTF8_SUBSTITUTE);
        return $json === false ? '' : $json;
    }

    /**
     * Create a cryptographically secure secret of random bytes.
     *
     * The returned secret is hex-encoded, so it is twice as long as $characters.
     *
     * NOTE: Secrets are meant to be stored, as the same secret used to
     * encode a JWT must be used to validate/decode it.
     *
     * @param int<1, max> $characters (Number of random bytes, must be greater than 0)
     * @return string
     * @throws Exception
     */
    public static function createSecret(int $characters = 32): string
    {
        return bin2hex(random_bytes($characters));
    }

    /*
     * ############################################################
     * Header
     * ############################################################
     */

    /**
     * @var array<string, mixed>
     */
    protected array $header = [
        'typ' => 'JWT',
        'alg' => 'HS256'
    ];

    /**
     * Returns current header array.
     *
     * @return array<string, mixed>
     */
    public function getHeader(): array
    {
        return $this->header;
    }

    /**
     * Set custom value(s) to the current header array.
     *
     * @param array<string, mixed> $header (Key / value pairs to set to the header array)
     * @return self
     */
    public function setHeader(array $header): self
    {
        $this->header = array_replace($this->header, $header);
        return $this;
    }

    /**
     * Remove header key, if existing.
     *
     * @param string $key
     * @return self
     */
    public function removeHeader(string $key): self
    {
        unset($this->header[$key]);
        return $this;
    }

    /*
     * ############################################################
     * Payload
     * ############################################################
     */

    /**
     * @var array<string, mixed>
     */
    protected array $payload = [];

    /**
     * Returns current payload array.
     *
     * @return array<string, mixed>
     */
    public function getPayload(): array
    {
        return $this->payload;
    }

    /**
     * Set custom value(s) to the current payload array.
     *
     * @param array<string, mixed> $payload (Key / value pairs to set to the payload array)
     * @return self
     */
    public function setPayload(array $payload): self
    {
        $this->payload = array_replace($this->payload, $payload);
        return $this;
    }

    /**
     * Remove payload key, if existing.
     *
     * @param string $key
     * @return self
     */
    public function removePayload(string $key): self
    {
        unset($this->payload[$key]);
        return $this;
    }

    /**
     * Remove all keys from the current payload array.
     *
     * @return self
     */
    public function clearPayload(): self
    {
        $this->payload = [];
        return $this;
    }

    /**
     * Set audience.
     *
     * @param string $aud
     * @return self
     */
    public function aud(string $aud): self
    {
        $this->payload['aud'] = $aud;

        return $this;
    }

    /**
     * Set expiration time.
     *
     * @param int $exp
     * @return self
     */
    public function exp(int $exp): self
    {
        $this->payload['exp'] = $exp;

        return $this;
    }

    /**
     * Set issued at time.
     *
     * @param int $iat
     * @return self
     */
    public function iat(int $iat): self
    {
        $this->payload['iat'] = $iat;

        return $this;
    }

    /**
     * Set issuer.
     *
     * @param string $iss
     * @return self
     */
    public function iss(string $iss): self
    {
        $this->payload['iss'] = $iss;

        return $this;
    }

    /**
     * Set JWT ID.
     *
     * @param string $jti
     * @return self
     */
    public function jti(string $jti): self
    {
        $this->payload['jti'] = $jti;

        return $this;
    }

    /**
     * Set not before time.
     *
     * @param int $nbf
     * @return self
     */
    public function nbf(int $nbf): self
    {
        $this->payload['nbf'] = $nbf;

        return $this;
    }

    /**
     * Set subject.
     *
     * @param string $sub
     * @return self
     */
    public function sub(string $sub): self
    {
        $this->payload['sub'] = $sub;

        return $this;
    }

    /*
     * ############################################################
     * General
     * ############################################################
     */

    /**
     * Encode and return a signed JWT.
     *
     * @param array<string, mixed> $payload
     * @return string
     */
    public function encode(array $payload = []): string
    {

        if (!empty($payload)) {
            $this->setPayload($payload);
        }

        $header = $this->_base64UrlEncode($this->jsonEncode($this->header));

        $payload = $this->_base64UrlEncode($this->jsonEncode($this->payload));

        $signature = $this->_base64UrlEncode($this->_sign($header . '.' . $payload));

        return $header . '.' . $payload . '.' . $signature; // Return signed JWT

    }

    /**
     * Removes "Bearer " (case-insensitive) and surrounding whitespace from the string
     * in case the entire Authorization header was used, and ensure the JWT is composed of
     * 3 elements separated by "."
     *
     * Returns array of JWT elements.
     *
     * header
     * payload
     * signature
     *
     * @param string $jwt
     *
     * @return array{header: string, payload: string, signature: string}
     * @throws TokenException
     */
    protected function _tokenToArray(string $jwt): array
    {

        $jwt = trim($jwt);
        $jwt = explode('.', preg_replace('/^Bearer\s+/i', '', $jwt) ?? $jwt);

        if (count($jwt) !== 3) {
            throw new TokenException('Invalid structure');
        }

        return [
            'header' => $jwt[0],
            'payload' => $jwt[1],
            'signature' => $jwt[2]
        ];

    }

    /**
     * Throw exception if the signature of the token elements is invalid.
     *
     * @param array{header: string, payload: string, signature: string} $elements
     *
     * @return void
     * @throws TokenException
     */
    private function checkSignature(array $elements): void
    {

        $expected = $this->_base64UrlEncode($this->_sign($elements['header'] . '.' . $elements['payload']));

        if (!hash_equals($expected, $elements['signature'])) {
            throw new TokenException('Invalid signature');
        }

    }

    /**
     * Returns value as a NumericDate if it is an int, float or numeric string, or null if not.
     *
     * @param mixed $value
     * @return float|null
     */
    private function numericDate(mixed $value): ?float
    {

        if (is_int($value) || is_float($value) || (is_string($value) && is_numeric($value))) {
            return (float)$value;
        }

        return null;

    }

    /**
     * Throw exception if the "iat", "nbf" or "exp" claims exist and are invalid.
     *
     * @param mixed $payload (Decoded payload)
     * @return void
     * @throws TokenException
     */
    private function checkClaims(mixed $payload): void
    {

        if (!is_array($payload)) {
            return;
        }

        $now = time();

        if (isset($payload['iat']) && (null === ($value = $this->numericDate($payload['iat'])) || $value > $now + static::LEEWAY)) {
            throw new TokenException('Invalid iat claim');
        }

        if (isset($payload['nbf']) && (null === ($value = $this->numericDate($payload['nbf'])) || $value > $now + static::LEEWAY)) {
            throw new TokenException('Invalid nbf claim');
        }

        if (isset($payload['exp']) && (null === ($value = $this->numericDate($payload['exp'])) || $value <= $now)) {
            throw new TokenException('Invalid exp claim');
        }

    }

    /**
     * Decode a JWT.
     *
     * This method validates the token structure as three segments separated by dots.
     *
     * The returned array will contain the keys "header", "payload" and "signature".
     *
     * If $validate = true, the signature and claims will also be validated.
     *
     * @param string $jwt (The JWT itself or the entire `Authorization` header can be used)
     * @param bool $validate (Validate signature and claims)
     * @return array{header: mixed, payload: mixed, signature: string}
     * @throws TokenException
     */
    public function decode(string $jwt, bool $validate = true): array
    {

        $elements = $this->_tokenToArray($jwt);

        if (true === $validate) {
            $this->checkSignature($elements);
        }

        $payload = json_decode($this->_base64UrlDecode($elements['payload']), true);

        if (true === $validate) {
            $this->checkClaims($payload);
        }

        return [
            'header' => json_decode($this->_base64UrlDecode($elements['header']), true),
            'payload' => $payload,
            'signature' => $elements['signature']
        ];

    }

    /**
     * Validate signature.
     *
     * @param string $jwt
     * @return self
     * @throws TokenException
     */
    public function validateSignature(string $jwt): self
    {
        $this->checkSignature($this->_tokenToArray($jwt));
        return $this;
    }

    /**
     * Validate the claims "iat", "nbf" and "exp", if existing.
     *
     * @param string $jwt
     * @return self
     * @throws TokenException
     */
    public function validateClaims(string $jwt): self
    {
        $this->checkClaims(json_decode($this->_base64UrlDecode($this->_tokenToArray($jwt)['payload']), true));
        return $this;
    }

}
