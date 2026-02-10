package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
)

// for testing
var tlsCert = `-----BEGIN CERTIFICATE-----
MIIFPzCCAyegAwIBAgIUC2nMzv/CakrkCsnSild7aIG/3K8wDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDIxMDExMjI0NloXDTM2MDIw
ODExMjI0NlowFDESMBAGA1UEAwwJbG9jYWxob3N0MIICIjANBgkqhkiG9w0BAQEF
AAOCAg8AMIICCgKCAgEAqI8ZsGqKnfgqgwn8OAzWvjxQSiu5sKxWn+4run85XOh9
mpRtOAKc3VNi78Mp7Ygo6bhM26LpKFpqDVzMkqSixPDNOVVmFKQfNC3SlM5NISuA
OjfZ+NQJkKfKU2vTZ470sMY84pxOJT4mOhnjKsPMQoP2Vu9wqA7s2F0HHjt8vOgw
0cDbIZcS1/EYxnH5BcsdHL4xwtipa1FOdYdXbXdwku/ERX8mU6HWv/atzEPXTCHi
4BLQmNn+52A5CKctdmUH9nPyLg4ev6HAZS1ic8XS3fWRUQ7lagD0hMOC9UEVdKyu
LkiDiczX/Xx6Dv7oJwaXuPTFPyhXxbFEwGHOb8ZAqDc90Mdfz5r96lhmwoUx5nfN
zPgAl6TujDl2n3wFZjM/k/Af+NO3MtWFQWAxm6j0cCbb28zut0aLi8Pmx3D0NSRu
hTs/NC+KzwkluhCWYh70WAyyUconX4bfZ8ujKNBC7/Tz4RrwoKhM6Nbsw4MrXTzZ
LX26MgI7NNs6nPxkEGebVJWQefUzyGsfw+Jq5Nib+ElMfLCndfpkk4RSiYVuz3uj
Bz8aonf2zRWnQyimFB9/RSNiNTl9EJpFesQh9XPb1/BzOe/j2DRGd1xLZ88WnKpp
d4k4jyo+FsjfxCpOy2wlhiRhMahdEbcZ8CC7Dbwdk/5C4B/12s0C+oHeauvFIMUC
AwEAAaOBiDCBhTBUBgNVHREETTBLhwR/AAABhwSsEgA8gg9henVyaXRlLmF6dXJp
dGWCIWF6dXJpdGUuYXp1cml0ZS5zdmMuY2x1c3Rlci5sb2NhbIIJbG9jYWxob3N0
MA4GA1UdDwEB/wQEAwIC5DAdBgNVHQ4EFgQUPKAfg9QSey600m+JNTDtKEiODYMw
DQYJKoZIhvcNAQELBQADggIBAJNRXMCNMBJGIVy4/+I6GNuPPeiPy44XfUlt8tCI
2gKVqGj5ue9QXU7Z4KwTLCNj0/iDLgOto1HzQcQDSD+QG005Z8O6KO4xevOEEPld
K/lpxqvBjhp1Wtlsak6h9OPrs9HPDgR6mLbNYKOLh1behFMngWZQH6RvrE8ZHghq
dzGageasTUlUwFi9NueJ6WpoZTrovsyP0Q0EOMK+CkeJTiD/HCqb6tyvx+r/mPhu
loMC3hhQVCtQT75OrebBvevU+ZQF7sBy/O8wxTjIOSWyF1XIq/NgpblfeMVWY3+j
x5nLdtC25F+jNiBcGXz4gqjVwGgYT3Uy9HjRu3PhqlsJfh2/XtHxCwLVpHCl/xEo
inZgFTd2iVPdARCoOep4MfS23IontyS1ktTH6oOkDlb4Yr1J8a7w1XpatEo/55Ds
9jwQJzi2HWfSc+Zt2uZr9zpBUvWwoq6DlhdaUl8vjg8HiWtHl/TzM0A/qGar+2wl
DuIioIwkrA5BaiJTvwzfvn0rfhEi4un3Un+0k99nQyH3tQgqIdiTmRvVtTdcVpJ9
zGN6BD0yiTU8eEB+8Dd+feqGZpGifp0J6EL7xb+MSwxEOiq4fkUODCq98VqXXSKY
I2f8SgevOdNCwmzyLgm2Uu+kbkGya4Ywl9Qmojz/fAJV+kZbV2kt2xakJf4Jpk2E
tst4
-----END CERTIFICATE-----`

type AzBlobClient struct {
	Client *azblob.Client
}

func getClientOptions(opts *Opts) (*azblob.ClientOptions, error) {
	if !opts.tlsEnabled {
		return &azblob.ClientOptions{}, nil
	}

	// If Custom certificates are not provided this won't be needed
	transport, err := getTransport(opts)
	if err != nil {
		return nil, fmt.Errorf("error getting transport: %w", err)
	}

	return &azblob.ClientOptions{
		ClientOptions: policy.ClientOptions{
			Transport: &http.Client{
				Transport: transport,
			},
		},
	}, nil
}

func NewAzBlobClient(accountName, accountKey string) (*AzBlobClient, error) {
	serviceURL := os.Getenv("AZURE_SERVICE_URL")

	opts := &Opts{
		tlsEnabled: true,
		tlsCACert:  []byte(tlsCert),
	}

	clientOptions, err := getClientOptions(opts)
	if err != nil {
		return nil, err
	}

	if accountKey != "" {
		fmt.Println("Creating new client with shared key credentials")

		cred, err := azblob.NewSharedKeyCredential(accountName, accountKey)
		if err != nil {
			return nil, err
		}

		client, err := azblob.NewClientWithSharedKeyCredential(serviceURL, cred, clientOptions)
		if err != nil {
			return nil, fmt.Errorf("error creating new client with default credentials: %w", err)
		}

		return &AzBlobClient{
			Client: client,
		}, nil
	}

	fmt.Println("Creating new client with default credentials")
	tokenCred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, err
	}

	client, err := azblob.NewClient(serviceURL, tokenCred, clientOptions)
	if err != nil {
		return nil, fmt.Errorf("error creating new client with default credentials: %w", err)
	}

	return &AzBlobClient{
		Client: client,
	}, nil
}

func (c *AzBlobClient) createContainerIfNotExists(ctx context.Context, containerName string) error {
	_, err := c.Client.CreateContainer(ctx, containerName, nil)
	if err != nil {
		// Ref: https://pkg.go.dev/github.com/Azure/azure-sdk-for-go/sdk/azcore#ResponseError
		var respErr *azcore.ResponseError
		if errors.As(err, &respErr) {
			switch respErr.StatusCode {
			case http.StatusConflict:
				return nil // Already exists
			default:
				return respErr
			}
		}
	}

	return nil
}

func (c *AzBlobClient) UploadBlob(ctx context.Context, containerName string, blobName string, src io.Reader) (azblob.UploadStreamResponse, error) {
	return c.Client.UploadStream(ctx,
		containerName,
		blobName,
		src,
		&azblob.UploadStreamOptions{},
	)
}

func (c *AzBlobClient) DownloadBlob(ctx context.Context, containerName string, blobName string) (azblob.DownloadStreamResponse, error) {
	return c.Client.DownloadStream(ctx, containerName, blobName, nil)
}

func (c *AzBlobClient) ListBlobs(ctx context.Context, containerName string) error {
	pager := c.Client.NewListBlobsFlatPager(containerName, nil)
	for pager.More() {
		resp, err := pager.NextPage(ctx)
		if err != nil {
			return err
		}

		for _, v := range resp.Segment.BlobItems {
			fmt.Println(*v.Name)
		}
	}
	return nil
}

func (c *AzBlobClient) ListContainers(ctx context.Context) error {
	pager := c.Client.NewListContainersPager(&azblob.ListContainersOptions{})

	for pager.More() {
		resp, err := pager.NextPage(ctx)
		if err != nil {
			return err
		}

		for _, v := range resp.ContainerItems {
			fmt.Println(*v.Name)
		}
	}

	return nil
}

func (c *AzBlobClient) DeleteBlob(ctx context.Context, containerName string, blobName string) (azblob.DeleteBlobResponse, error) {
	return c.Client.DeleteBlob(ctx, containerName, blobName, nil)
}

func (c *AzBlobClient) DeleteContainer(ctx context.Context, containerName string) (azblob.DeleteContainerResponse, error) {
	return c.Client.DeleteContainer(ctx, containerName, nil)
}

type Opts struct {
	tlsEnabled bool
	tlsCACert  []byte
}

func getTransport(opts *Opts) (http.RoundTripper, error) {
	if !opts.tlsEnabled {
		return http.DefaultTransport, nil
	}
	caCertPool := x509.NewCertPool()
	if ok := caCertPool.AppendCertsFromPEM(opts.tlsCACert); !ok {
		return nil, errors.New("unable to add CA cert to pool")
	}

	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{
			RootCAs:            caCertPool,
			InsecureSkipVerify: false,
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}, nil
}

func main() {
	containerName := "testcontainer-2"
	accountName := os.Getenv("AZURE_STORAGE_ACCOUNT_NAME")
	accountKey := os.Getenv("AZURE_STORAGE_ACCOUNT_KEY")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*30)
	defer cancel()

	client, err := NewAzBlobClient(accountName, accountKey)
	if err != nil {
		panic(err)
	}

	fmt.Println()
	fmt.Println("Listing Containers")
	if err = client.ListContainers(ctx); err != nil {
		log.Fatal(err)
	}

	fmt.Println()
	fmt.Println("Creating contaiener")
	if err = client.createContainerIfNotExists(ctx, containerName); err != nil {
		log.Fatal(err)
	}

	fmt.Println()
	fmt.Println("Listing Containers")
	if err = client.ListContainers(ctx); err != nil {
		log.Fatal(err)
	}

	fmt.Println()
	fmt.Println("Uploading Blob")
	blobData := "Hello world!"
	blobName := "HelloWorld.txt"
	if _, err = client.UploadBlob(ctx, containerName, blobName, strings.NewReader(blobData)); err != nil {
		log.Fatal(err)
	}

	fmt.Println()
	fmt.Println("Downloading file in memory")
	blobDownloadResponse, err := client.DownloadBlob(ctx, containerName, blobName)
	if err != nil {
		log.Fatal(err)
	}

	// Use the bytes.Buffer object to read the downloaded data.
	// RetryReaderOptions has a lot of in-depth tuning abilities, but for the sake of simplicity, we'll omit those here.
	reader := blobDownloadResponse.Body
	defer reader.Close()
	downloadData, err := io.ReadAll(reader)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println()
	fmt.Printf("File contents are: %s\n", string(downloadData))

	if string(downloadData) != blobData {
		log.Fatal("Uploaded data should be same as downloaded data")
	}

	fmt.Println()
	fmt.Println("Listing blobs")
	if err := client.ListBlobs(ctx, containerName); err != nil {
		log.Fatal(err)
	}

	fmt.Println()
	fmt.Println("Deleting blobs")
	if _, err := client.DeleteBlob(ctx, containerName, blobName); err != nil {
		log.Fatal(err)
	}

	fmt.Println()
	fmt.Println("Listing again")
	if err := client.ListBlobs(ctx, containerName); err != nil {
		log.Fatal(err)
	}

	fmt.Println()
	fmt.Println("Deleting container")
	if _, err := client.DeleteContainer(ctx, containerName); err != nil {
		log.Fatal(err)
	}

	fmt.Println()
	fmt.Println("Listing Containers")
	if err := client.ListContainers(ctx); err != nil {
		log.Fatal(err)
	}
}
