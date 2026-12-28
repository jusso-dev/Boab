# How we retired MD5

SHA-1 is not accepted, and RSA-2048 is being replaced by ML-KEM-768.
Run `openssl dgst -md5` to check an old file.

```sh
openssl genrsa -out key.pem 1024
```

- In a list:

  ```python
  hashlib.sha1(data)
  ```

1. ~~~
   openssl dhparam 2048
   ```
   openssl enc -rc4
   ~~~

> ````text
> openssl enc -des-ede3-cbc
> ```
> ssh-keygen -t dsa
> ````

``` not a block, because it `ends` here ``` and DSA-1024 is prose.

Ed25519 is prose too.

```yaml
key_algorithm: ED25519
