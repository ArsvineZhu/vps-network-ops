package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ArsvineZhu/vps-network-ops/dataplane/internal/syn"
	"github.com/florianl/go-nfqueue/v2"
)

type config struct {
	Queue    uint16        `json:"queue"`
	Mask     uint32        `json:"mask"`
	Profiles []syn.Profile `json:"profiles"`
}

func readConfig(path string) (config, error) {
	var c config
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close()
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, err
	}
	if c.Queue == 0 || c.Mask == 0 || len(c.Profiles) == 0 {
		return c, errors.New("missing queue, mask or profiles")
	}
	marks := make(map[uint32]bool, len(c.Profiles))
	for _, p := range c.Profiles {
		if p.Mark == 0 || p.Mark&^c.Mask != 0 || marks[p.Mark] || p.Window == 0 || len(p.Layout) == 0 || len(p.Layout) > 20 {
			return c, fmt.Errorf("invalid SYN profile for mark %#x", p.Mark)
		}
		marks[p.Mark] = true
		for _, option := range p.Layout {
			switch option {
			case 1, 2, 3, 4, 8:
			default:
				return c, fmt.Errorf("unsupported TCP option %d", option)
			}
		}
	}
	return c, nil
}

func notifyReady() error {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return nil
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte("READY=1"))
	return err
}

func serve(ctx context.Context, c config) error {
	queue, err := nfqueue.Open(&nfqueue.Config{
		NfQueue: c.Queue, MaxQueueLen: 4096, MaxPacketLen: syn.BufferSize + 1,
		Copymode: nfqueue.NfQnlCopyPacket, WriteTimeout: time.Second,
	})
	if err != nil {
		return err
	}
	defer queue.Close()
	profiles := make(map[uint32]syn.Profile, len(c.Profiles))
	for _, profile := range c.Profiles {
		profiles[profile.Mark] = profile
	}

	// One queue reader invokes the callback serially. The verdict send consumes
	// the packet before this buffer is reused.
	var dst [syn.BufferSize]byte
	failed := make(chan error, 1)
	stop := func(err error) int { failed <- err; return 1 }
	err = queue.RegisterWithErrorFunc(ctx, func(a nfqueue.Attribute) int {
		if a.PacketID == nil {
			return stop(errors.New("NFQUEUE packet without an ID"))
		}
		var packet []byte
		if a.Mark != nil && a.Payload != nil {
			if profile, ok := profiles[*a.Mark&c.Mask]; ok {
				packet = syn.Rewrite(&dst, *a.Payload, profile)
			}
		}
		var err error
		if packet == nil {
			err = queue.SetVerdict(*a.PacketID, nfqueue.NfDrop)
		} else {
			err = queue.SetVerdictModPacket(*a.PacketID, nfqueue.NfAccept, packet)
		}
		if err != nil {
			return stop(err)
		}
		return 0
	}, func(err error) int {
		if errors.Is(err, syscall.ENOBUFS) {
			return 0
		}
		return stop(err)
	})
	if err != nil {
		return err
	}
	if err := notifyReady(); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-failed:
		return err
	}
}

func main() {
	path := flag.String("config", "", "SYN queue configuration file")
	check := flag.Bool("check", false, "validate the configuration and exit")
	flag.Parse()
	c, err := readConfig(*path)
	if err != nil {
		log.Fatal(err)
	}
	if *check {
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := serve(ctx, c); err != nil {
		log.Fatal(err)
	}
}
