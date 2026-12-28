// Command aws-waf-solve prints an aws-waf-token cookie value for a URL behind an AWS WAF challenge.
//
// Usage:
//
//	aws-waf-solve --url https://www.ocado.com/search?q=milk --ua "<user agent>"
//
// It fetches the URL once. On an HTTP 202 challenge page it solves the challenge
// with github.com/andreyfesunov/awswaf and prints the token on stdout. Any other
// response exits 3 ("not challenged": the page is reachable); a failed solve
// exits 1. Reasons go to stderr.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/andreyfesunov/awswaf"
)

var client = &http.Client{Timeout: 20 * time.Second}

// errNotChallenged means the URL answered normally, so there is nothing to solve.
var errNotChallenged = errors.New("not challenged")

// exitNotChallenged lets callers tell "not blocked" apart from a failed solve.
const exitNotChallenged = 3

func main() {
	target := flag.String("url", "", "challenged page URL")
	ua := flag.String("ua", "", "User-Agent the token will be used with")
	flag.Parse()
	if *target == "" || *ua == "" {
		fail("usage: aws-waf-solve --url <url> --ua <user agent>")
	}
	token, err := solve(*target, *ua)
	if errors.Is(err, errNotChallenged) {
		fmt.Fprintln(os.Stderr, "aws-waf-solve:", err)
		os.Exit(exitNotChallenged)
	}
	if err != nil {
		fail(err.Error())
	}
	fmt.Println(token)
}

// solve fetches target and, if it is a WAF challenge, returns a solved token.
func solve(target, ua string) (string, error) {
	u, err := url.Parse(target)
	if err != nil {
		return "", err
	}
	status, page, err := get(target, ua, "text/html,application/xhtml+xml")
	if err != nil {
		return "", err
	}
	if status != http.StatusAccepted {
		return "", fmt.Errorf("%w (HTTP %d)", errNotChallenged, status)
	}
	goku, host, err := awswaf.Extract(page)
	if err != nil {
		return "", fmt.Errorf("read challenge page: %w", err)
	}
	_, js, err := get("https://"+host+"/challenge.js", ua, "*/*")
	if err != nil {
		return "", fmt.Errorf("fetch challenge.js: %w", err)
	}
	waf, err := awswaf.NewWaf(host, u.Hostname(), ua, goku, js, "", 60)
	if err != nil {
		return "", err
	}
	token, err := waf.Run()
	if err != nil {
		return "", fmt.Errorf("solve: %w", err)
	}
	if strings.TrimSpace(token) == "" {
		return "", fmt.Errorf("solve returned an empty token")
	}
	return token, nil
}

// get performs one GET and returns the status and body.
func get(target, ua, accept string) (int, string, error) {
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", accept)
	req.Header.Set("Accept-Language", "en-GB,en;q=0.9")
	res, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	return res.StatusCode, string(body), err
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "aws-waf-solve:", msg)
	os.Exit(1)
}
