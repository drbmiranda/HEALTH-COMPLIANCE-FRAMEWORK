export function createGetPatientTool({ vaultSdk }) {
  return {
    name: 'get-patient',
    resourceType: 'patient_record',
    description: 'Fetch a patient record from the secure vault by UUID.',
    outputFieldMap: {
      patient_id: 'patient_id',
      full_name: 'full_name',
      first_name: 'first_name',
      last_initial: 'last_initial',
      dob: 'dob',
      diagnosis: 'diagnosis',
      medications: 'medications',
      screening_status: 'screening_status',
      notes: 'notes',
      grade_level: 'grade_level',
    },
    supportsRedaction: true,
    validateArgs(args) {
      if (!args?.uuid) {
        throw new Error('INVALID_ARGS:uuid');
      }
    },
    async handler(args, context) {
      const record = await vaultSdk.get(args.uuid, context);
      return {
        patient_id: record.patient_id,
        full_name: record.full_name,
        first_name: record.first_name,
        last_initial: record.last_initial,
        dob: record.dob,
        diagnosis: record.diagnosis,
        medications: record.medications,
        screening_status: record.screening_status,
        notes: record.notes,
        grade_level: record.grade_level,
      };
    },
  };
}
