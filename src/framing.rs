use prost::Message;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const MAX_HEADER_BYTES: usize = 1024 * 1024;
pub const MAX_DATA_BYTES: usize = 16 * 1024 * 1024;

#[derive(Serialize, Deserialize, Debug)]
pub struct AmpHeader {
    pub metadata: HashMap<String, String>,
}

pub async fn read_exactly(
    stream: &mut quinn::RecvStream,
    len: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    if len > MAX_DATA_BYTES {
        return Err(format!("read_exactly length {} exceeds max {}", len, MAX_DATA_BYTES).into());
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

pub async fn write_frame<M: Message>(
    stream: &mut quinn::SendStream,
    msg: &M,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let header = AmpHeader {
        metadata: HashMap::new(),
    };
    let header_bytes = rmp_serde::to_vec_named(&header)?;
    
    let header_len = (header_bytes.len() as u32).to_le_bytes();
    stream.write_all(&header_len).await?;
    stream.write_all(&header_bytes).await?;

    let mut data_bytes = Vec::new();
    msg.encode(&mut data_bytes)?;

    let data_len = (data_bytes.len() as u32).to_le_bytes();
    stream.write_all(&data_len).await?;
    stream.write_all(&data_bytes).await?;

    Ok(())
}

pub async fn write_raw_frame(
    stream: &mut quinn::SendStream,
    data_bytes: &[u8],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let header = AmpHeader {
        metadata: HashMap::new(),
    };
    let header_bytes = rmp_serde::to_vec_named(&header)?;
    
    let header_len = (header_bytes.len() as u32).to_le_bytes();
    stream.write_all(&header_len).await?;
    stream.write_all(&header_bytes).await?;

    let data_len = (data_bytes.len() as u32).to_le_bytes();
    stream.write_all(&data_len).await?;
    stream.write_all(data_bytes).await?;

    Ok(())
}

pub async fn read_raw_frame(
    stream: &mut quinn::RecvStream,
) -> Result<(AmpHeader, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
    let len_buf = read_exactly(stream, 4).await?;
    let header_len = u32::from_le_bytes(len_buf.try_into().unwrap()) as usize;
    if header_len > MAX_HEADER_BYTES {
        return Err(format!("frame header too large: {}", header_len).into());
    }

    let header_data = read_exactly(stream, header_len).await?;
    let header: AmpHeader = rmp_serde::from_slice(&header_data)?;

    let len_buf2 = read_exactly(stream, 4).await?;
    let data_len = u32::from_le_bytes(len_buf2.try_into().unwrap()) as usize;
    if data_len > MAX_DATA_BYTES {
        return Err(format!("frame payload too large: {}", data_len).into());
    }

    let data = read_exactly(stream, data_len).await?;

    Ok((header, data))
}
