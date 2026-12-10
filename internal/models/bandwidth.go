package models

import "time"

// BandwidthDaily holds the network traffic of one server for one UTC day. Rows are
// added to while the server runs and read back by the Panel for daily statistics
// and transfer quotas.
type BandwidthDaily struct {
	ServerUUID string    `gorm:"column:server_uuid;primaryKey;type:uuid;not null" json:"server"`
	Day        string    `gorm:"column:day;primaryKey;size:10;not null" json:"date"`
	RxBytes    int64     `gorm:"column:rx_bytes;not null;default:0" json:"rx_bytes"`
	TxBytes    int64     `gorm:"column:tx_bytes;not null;default:0" json:"tx_bytes"`
	UpdatedAt  time.Time `gorm:"column:updated_at" json:"-"`
}

// TableName specifies the table name for GORM.
func (BandwidthDaily) TableName() string {
	return "bandwidth_daily"
}

// BandwidthState is the last cumulative network counter seen for a server's
// container. It lets Wings carry on counting after a restart without counting the
// traffic since the container started a second time.
type BandwidthState struct {
	ServerUUID     string    `gorm:"column:server_uuid;primaryKey;type:uuid;not null"`
	LastRx         int64     `gorm:"column:last_rx;not null;default:0"`
	LastTx         int64     `gorm:"column:last_tx;not null;default:0"`
	ContainerStart time.Time `gorm:"column:container_start"`
	UpdatedAt      time.Time `gorm:"column:updated_at"`
}

// TableName specifies the table name for GORM.
func (BandwidthState) TableName() string {
	return "bandwidth_state"
}
