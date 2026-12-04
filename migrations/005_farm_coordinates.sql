-- Add optional map coordinates for each farm.
-- Run from backend/ with: npm run migrate:farm-coordinates
SET NAMES utf8mb4;

SET @q = IF(
  (SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE() AND table_name = 'aquaculture_farms'
      AND column_name = 'latitude') = 0,
  'ALTER TABLE aquaculture_farms ADD COLUMN latitude DECIMAL(10,7) DEFAULT NULL',
  'SELECT ''farm coordinates: latitude column already present'' AS info');
PREPARE stmt FROM @q; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @q = IF(
  (SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE() AND table_name = 'aquaculture_farms'
      AND column_name = 'longitude') = 0,
  'ALTER TABLE aquaculture_farms ADD COLUMN longitude DECIMAL(10,7) DEFAULT NULL',
  'SELECT ''farm coordinates: longitude column already present'' AS info');
PREPARE stmt FROM @q; EXECUTE stmt; DEALLOCATE PREPARE stmt;
