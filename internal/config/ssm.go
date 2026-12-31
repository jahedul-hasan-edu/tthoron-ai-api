package config

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
)

// SSMVar names an AWS Systems Manager parameter (SecureString) that holds the APP_CONFIG JSON. It keeps
// the secrets out of the Lambda function's settings, where anyone who can view the function reads them.
const SSMVar = "APP_CONFIG_SSM_PARAMETER"

// configJSON returns the settings JSON, from APP_CONFIG or from the parameter named by SSMVar.
func configJSON() (string, error) {
	raw, name := os.Getenv(ConfigVar), os.Getenv(SSMVar)
	if name == "" {
		return raw, nil
	}
	if raw != "" {
		return "", fmt.Errorf("set %s or %s, not both", ConfigVar, SSMVar)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second) // Lambda allows 10 s to start
	defer cancel()
	v, err := readParameter(ctx, name)
	if err != nil {
		return "", fmt.Errorf("read %s %q: %w", SSMVar, name, err)
	}
	return v, nil
}

// readParameter is a variable so tests need no AWS access.
var readParameter = func(ctx context.Context, name string) (string, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return "", err
	}
	out, err := ssm.NewFromConfig(cfg).GetParameter(ctx, &ssm.GetParameterInput{Name: aws.String(name), WithDecryption: aws.Bool(true)})
	if err != nil {
		return "", err
	}
	if out.Parameter == nil || aws.ToString(out.Parameter.Value) == "" {
		return "", errors.New("the parameter is empty")
	}
	return *out.Parameter.Value, nil
}
