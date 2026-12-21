// SPDX-License-Identifier: AGPL-3.0-only

//! Simulated device servers/backends for reference drivers (PV-10.7, CLAIM-34.1/34.3).

pub mod bacnet_server;
pub mod ble;
pub mod ccsds_server;
pub mod cold_room;
pub mod dnp3_server;
pub mod iec104_server;
pub mod iec61850_server;
pub mod modbus_server;
pub mod ocpp_server;
pub mod onewire;
pub mod opcua_server;
pub mod simulators;
pub mod sunspec_server;

pub use bacnet_server::{
    BacnetSimDevice, BacnetSimServer, BacnetSimServerHandle, BacnetSimServerOptions,
};
pub use ble::SimBleGattPeripheral;
pub use ccsds_server::{
    CcsdsFaults, CcsdsSim, CcsdsSimDevice, CcsdsSimServer, CcsdsSimServerHandle,
};
pub use cold_room::ColdRoomThermalSim;
pub use dnp3_server::{Dnp3Faults, Dnp3Sim, Dnp3SimDevice, Dnp3SimServer, Dnp3SimServerHandle};
pub use iec104_server::{
    Iec104Faults, Iec104Sim, Iec104SimDevice, Iec104SimServer, Iec104SimServerHandle,
};
pub use iec61850_server::{
    Iec61850Faults, Iec61850Sim, Iec61850SimDevice, Iec61850SimServer, Iec61850SimServerHandle,
};
pub use modbus_server::{ModbusServerHandle, ModbusSimServer};
pub use ocpp_server::{OcppFaults, OcppSim, OcppSimDevice, OcppSimServer, OcppSimServerHandle};
pub use onewire::SimOneWireBus;
pub use opcua_server::{
    OpcUaFaults, OpcUaSim, OpcUaSimDevice, OpcUaSimServer, OpcUaSimServerHandle,
};
pub use simulators::{
    GateState, Sim4To20MaAdc, SimGateController, SimulatorDescriptor, SimulatorKind,
};
pub use sunspec_server::{
    SunSpecFaults, SunSpecSim, SunSpecSimDevice, SunSpecSimServer, SunSpecSimServerHandle,
};
