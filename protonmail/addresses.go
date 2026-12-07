package protonmail

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

type (
	AddressSend   int
	AddressStatus int
	AddressType   int
)

const (
	AddressSendDisabled AddressSend = iota
	AddressSendPrimary
	AddressSendSecondary
)

const (
	AddressDisabled AddressStatus = iota
	AddressEnabled
)

const (
	AddressOriginal AddressType = iota
	AddressAlias
	AddressCustom
)

type Address struct {
	ID          string
	DomainID    string
	Email       string
	Send        AddressSend
	Receive     int
	Status      AddressStatus
	Type        AddressType
	Order       int64
	DisplayName string
	Signature   string // HTML
	HasKeys     int
	Keys        []*PrivateKey
}

func (c *Client) ListAddresses() ([]*Address, error) {
	// TODO: Page, PageSize
	req, err := c.newRequest(http.MethodGet, "/addresses", nil)
	if err != nil {
		return nil, err
	}

	var respData struct {
		resp
		Addresses []*Address
	}
	if err := c.doJSON(req, &respData); err != nil {
		return nil, err
	}

	return respData.Addresses, nil
}

// ResolveAddress resolves an email address case-insensitively against addrs.
// It fails closed if email is empty, not found, disabled, or cannot receive mail.
func ResolveAddress(addrs []*Address, email string) (*Address, error) {
	target := strings.TrimSpace(email)
	if target == "" {
		return nil, errors.New("only-address email is empty")
	}

	for _, addr := range addrs {
		if addr == nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(addr.Email), target) {
			if addr.ID == "" {
				return nil, fmt.Errorf("address %q has an empty ID", target)
			}
			if addr.Status != AddressEnabled {
				return nil, fmt.Errorf("address %q is disabled", target)
			}
			if addr.Receive == 0 {
				return nil, fmt.Errorf("address %q is disabled for receiving mail", target)
			}
			return addr, nil
		}
	}

	return nil, fmt.Errorf("address %q not found on account", target)
}
