package torcontrol

import "context"

// GetInfo is GETINFO key on a connection of its own, for the tests of how a
// reply is read.
func (c Client) GetInfo(ctx context.Context, key string) (string, error) {
	cn, err := c.open(ctx)
	if err != nil {
		return "", err
	}
	defer cn.Close()
	return cn.getinfo(key)
}
