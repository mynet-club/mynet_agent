//go:build mynet_xfer && cgo

package localapi

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

type albumOffer struct {
	sender  photoDestination
	code    string
	expires time.Time
}

func (x *xferService) offer(sender photoDestination, nonce string) (any, error) {
	if x.companion == nil || !xferUpload.MatchString(nonce) || albumQR == nil {
		return nil, errXferInput
	}
	x.offerPending = nil
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return nil, err
	}
	text := strings.Join([]string{"mynet-album-v1", sender.Node, sender.Cert, nonce, x.identity.Node, x.identity.Cert, hex.EncodeToString(challenge[:])}, "/")
	digest := sha256.Sum256([]byte(text))
	img, err := albumQR(text)
	if err != nil {
		return nil, errXferInput
	}
	x.offerPending = &albumOffer{sender, hex.EncodeToString(digest[:4]), time.Now().Add(3 * time.Minute)}
	return base64.StdEncoding.EncodeToString(img), nil
}

func (x *xferService) consume(code string) (photoDestination, error) {
	p := x.offerPending
	x.offerPending = nil
	if p == nil || !time.Now().Before(p.expires) || p.code != strings.ToLower(code) {
		return photoDestination{}, errors.New("核对码无效或已过期，请重新发起配对")
	}
	return p.sender, nil
}

var albumQR func(string) ([]byte, error)
