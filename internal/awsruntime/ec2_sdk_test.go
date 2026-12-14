// Copyright (c) 2026 Stanislav Kazachkov (SupiVPN).
// Licensed under AGPL-3.0-only. See LICENSE and COPYRIGHT.md.
// SPDX-License-Identifier: AGPL-3.0-only

package awsruntime

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
)

// Exercise the SDK's EC2 Query codec. A typed mock cannot catch a dropped
// hibernation flag, which would change how the fencer interprets "stopped".
func TestEC2FencingSDKObservation(t *testing.T) {
	const node = "i-00000000000000001"
	for _, hibernation := range []bool{false, true} {
		t.Run(fmt.Sprintf("hibernation=%t", hibernation), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.ParseForm() != nil ||
					r.PostForm.Get("Action") != "DescribeInstances" ||
					r.PostForm.Get("InstanceId.1") != node || r.PostForm.Has("InstanceId.2") {
					t.Error("expected a single instance observation")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "text/xml")
				fmt.Fprintf(w, `<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
<reservationSet><item><instancesSet><item>
  <instanceId>%s</instanceId>
  <instanceState><code>80</code><name>stopped</name></instanceState>
  <hibernationOptions><configured>%t</configured></hibernationOptions>
</item></instancesSet></item></reservationSet></DescribeInstancesResponse>`, node, hibernation)
			}))
			defer server.Close()
			client := ec2.NewFromConfig(aws.Config{
				Region: "eu-west-1", Credentials: aws.AnonymousCredentials{},
				HTTPClient: server.Client(), RetryMaxAttempts: 1,
			}, func(o *ec2.Options) { o.BaseEndpoint = aws.String(server.URL) })
			fencer, err := NewEC2Fencer(client, []string{node})
			if err != nil {
				t.Fatal(err)
			}
			state, err := fencer.Power(t.Context(), node)
			if hibernation {
				if err == nil || state != "" {
					t.Fatal("accepted a hibernation-enabled instance as stopped")
				}
			} else if err != nil || state != "stopped" {
				t.Fatalf("unexpected observation: state=%q err=%v", state, err)
			}
		})
	}
}
