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
MIIDPzCCAiegAwIBAgIUCVaqMXjnJzPdbR4MmHHo4gc9A3IwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDIxMDA4MjcxMloXDTM2MDIw
ODA4MjcxMlowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAys/TLQkkNzW7nue65cWuL+Ox6UbRRfa41Aot80KFepha
eGHbpA+cUAfSc/luXX0VjnmoXQ5v9UijC/ZCmZ8jX5kHQCinTapDd//TeYWwFlpT
8ltASXhoT5JOhuOLl4UOLAEpISIJ0GZtvbz7A0Rmfe5oCH1W9cBJsrbPzeK9omQy
TxJ4Aviw9/Ck2aGJtz2sBudM+gS/vj1VOoOv2oem4wS1lkPak+/eeuLv6GiuuwrU
el3jwg1M4iV/XafUrZLUVC/soAfrhJN3Y/OUYEi9KHj5StcGuLCxFc1o0umOExqb
2UWRTVukiMC6bBDmCB1tJawErKpVMPv1TkKsi8aIKQIDAQABo4GIMIGFMFQGA1Ud
EQRNMEuHBH8AAAGHBKwSADyCD2F6dXJpdGUuYXp1cml0ZYIhYXp1cml0ZS5henVy
aXRlLnN2Yy5jbHVzdGVyLmxvY2Fsgglsb2NhbGhvc3QwDgYDVR0PAQH/BAQDAgLk
MB0GA1UdDgQWBBRwQSuUlonYLoJTQ+3pibCrMVGmyjANBgkqhkiG9w0BAQsFAAOC
AQEAT/OgSWc4/jGktqqnyw+gqTdDjfT1acp2O6qblhnOU9Fm+T20U7JFRRyaeTAE
xFrJAfOHBaAwz2mpbiCZYm4pdwB5wnFTQtdwFnRuW6xRPAYJ3bQv7LJ2NSPqex9E
wHESt+bVJYpd73w3WJam+xRqRDDpXSlKjdAoACjQbRjphyYhiW2uVpKz4STBuVlz
4Y8rs3qJygA54ZeM5pC0HCtfLy9tNJqGoeSFifD+ni17PKO1QQ6nYM/K3TROtgmy
z5W/nqg2IiHMqRrjS6mW84QncIH9VZL6dNxoWmYPLkYltT4EaawowmPkojFbp5W2
262dJNrv1DDJHwtILw1/iUVGGg==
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
		tlsEnabled: false,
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
